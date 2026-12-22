use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use skidact_auth::NodeId;

pub const MAX_LEASES: usize = 128;
pub const MAX_LEASE_USES: u32 = 256;

#[cfg(target_os = "macos")]
const O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86", target_arch = "x86_64", target_arch = "riscv64")
))]
const O_NOFOLLOW: i32 = 0x20000;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const O_NOFOLLOW: i32 = 0x10000;
#[cfg(target_os = "macos")]
const O_NONBLOCK: i32 = 0x0004;
#[cfg(target_os = "linux")]
const O_NONBLOCK: i32 = 0x0800;

pub(crate) fn open_secure_append(path: &Path) -> Result<File, String> {
    let parent = path.parent().ok_or("missing parent directory")?;
    #[cfg(unix)]
    {
        use std::fs::DirBuilder;
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};

        if !parent.exists() {
            DirBuilder::new()
                .mode(0o700)
                .create(parent)
                .map_err(|e| format!("create dir: {e}"))?;
        }
        let dmeta = OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW | O_NONBLOCK)
            .open(parent)
            .and_then(|f| f.metadata())
            .map_err(|e| format!("stat dir: {e}"))?;
        if !dmeta.is_dir() || (dmeta.mode() & 0o7777) != 0o700 {
            return Err("InsecurePermissions: parent dir must be 0700 non-symlink".into());
        }
        let f = OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .mode(0o600)
            .custom_flags(O_NOFOLLOW | O_NONBLOCK)
            .open(path)
            .map_err(|e| format!("open wal: {e}"))?;
        let meta = f.metadata().map_err(|e| format!("stat wal: {e}"))?;
        if !meta.is_file()
            || (meta.mode() & 0o7777) != 0o600
            || meta.nlink() != 1
            || meta.uid() != dmeta.uid()
        {
            return Err("InsecurePermissions: file must be 0600 regular non-symlink".into());
        }
        Ok(f)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(parent).map_err(|e| format!("create dir: {e}"))?;
        OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .open(path)
            .map_err(|e| format!("open wal: {e}"))
    }
}

pub(crate) fn sync_parent_dir(path: &Path) -> Result<(), String> {
    let parent = path.parent().ok_or("missing parent directory")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let d = OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW | O_NONBLOCK)
            .open(parent)
            .map_err(|e| format!("open parent: {e}"))?;
        d.sync_all().map_err(|e| format!("sync parent: {e}"))?;
    }
    #[cfg(not(unix))]
    {
        let _ = fs::metadata(parent);
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CapabilityLease {
    pub lease_id: String,
    pub peer_id: [u8; 32],
    pub exact_topics: Vec<String>,
    pub schema_hash: [u8; 32],
    pub remaining_uses: u32,
    pub expires_at_unix_s: u64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum LeaseOp {
    Mint(CapabilityLease),
    Consume { lease_id: String },
    Revoke { lease_id: String },
}

struct WalBacking {
    path: PathBuf,
    file: File,
}

#[derive(Default)]
struct LeaseState {
    high_water_unix_s: u64,
    leases: BTreeMap<String, CapabilityLease>,
    wal: Option<WalBacking>,
}

/// Domain-agnostic capability lease store with optional `0600` fsync-before-consume WAL.
pub struct CapabilityLeaseWal {
    state: Mutex<LeaseState>,
}

impl CapabilityLeaseWal {
    pub fn in_memory() -> Self {
        Self {
            state: Mutex::new(LeaseState::default()),
        }
    }

    pub fn open(path: impl Into<PathBuf>) -> Result<Self, String> {
        let path = path.into();
        let mut file = open_secure_append(&path)?;
        let mut raw = String::new();
        file.read_to_string(&mut raw)
            .map_err(|e| format!("read lease wal: {e}"))?;
        if !raw.is_empty() && !raw.ends_with('\n') {
            return Err("corrupt or truncated lease WAL tail".into());
        }
        let mut leases = BTreeMap::new();
        for line in raw.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let op: LeaseOp =
                serde_json::from_str(line).map_err(|e| format!("corrupt lease WAL entry: {e}"))?;
            apply_op(&mut leases, op)?;
        }
        Ok(Self {
            state: Mutex::new(LeaseState {
                high_water_unix_s: 0,
                leases,
                wal: Some(WalBacking { path, file }),
            }),
        })
    }

    pub fn mint(&self, lease: CapabilityLease, now_unix_s: u64) -> Result<(), String> {
        if lease.remaining_uses == 0 || lease.remaining_uses > MAX_LEASE_USES {
            return Err("invalid lease use count".into());
        }
        if lease.expires_at_unix_s <= now_unix_s {
            return Err("lease already expired".into());
        }
        let mut g = self.state.lock().map_err(|_| "lease lock poisoned")?;
        g.high_water_unix_s = g.high_water_unix_s.max(now_unix_s);
        let eff_now = g.high_water_unix_s;
        g.leases
            .retain(|_, l| l.expires_at_unix_s > eff_now && l.remaining_uses > 0);
        if g.leases.len() >= MAX_LEASES {
            return Err("lease table full".into());
        }
        if g.leases.contains_key(&lease.lease_id) {
            return Err("duplicate lease_id".into());
        }
        let op = LeaseOp::Mint(lease);
        persist_op(g.wal.as_mut(), &op)?;
        apply_op(&mut g.leases, op)
    }

    /// Validates lease eligibility WITHOUT decrementing `remaining_uses`.
    pub fn check_eligible(
        &self,
        lease_id: &str,
        peer: &NodeId,
        tool_name: &str,
        schema_hash: &[u8; 32],
        now_unix_s: u64,
    ) -> Result<(), String> {
        let mut g = self.state.lock().map_err(|_| "lease lock poisoned")?;
        g.high_water_unix_s = g.high_water_unix_s.max(now_unix_s);
        let eff_now = g.high_water_unix_s;
        let lease = g.leases.get(lease_id).ok_or("unknown lease_id")?;
        validate_lease_match(lease, peer, tool_name, schema_hash, eff_now)
    }

    /// Atomically fsyncs decrement to WAL BEFORE returning `Ok(remaining_after)`.
    pub fn consume(
        &self,
        lease_id: &str,
        peer: &NodeId,
        tool_name: &str,
        schema_hash: &[u8; 32],
        now_unix_s: u64,
    ) -> Result<u32, String> {
        let mut g = self.state.lock().map_err(|_| "lease lock poisoned")?;
        g.high_water_unix_s = g.high_water_unix_s.max(now_unix_s);
        let eff_now = g.high_water_unix_s;
        let lease = g.leases.get(lease_id).ok_or("unknown lease_id")?;
        validate_lease_match(lease, peer, tool_name, schema_hash, eff_now)?;
        let op = LeaseOp::Consume {
            lease_id: lease_id.to_string(),
        };
        persist_op(g.wal.as_mut(), &op)?;
        apply_op(&mut g.leases, op)?;
        Ok(g.leases.get(lease_id).map_or(0, |l| l.remaining_uses))
    }

    pub fn revoke(&self, lease_id: &str) -> Result<(), String> {
        let mut g = self.state.lock().map_err(|_| "lease lock poisoned")?;
        if !g.leases.contains_key(lease_id) {
            return Ok(());
        }
        let op = LeaseOp::Revoke {
            lease_id: lease_id.to_string(),
        };
        persist_op(g.wal.as_mut(), &op)?;
        apply_op(&mut g.leases, op)
    }
}

fn validate_lease_match(
    lease: &CapabilityLease,
    peer: &NodeId,
    tool_name: &str,
    schema_hash: &[u8; 32],
    eff_now: u64,
) -> Result<(), String> {
    if lease.peer_id != peer.0 {
        return Err("lease peer mismatch".into());
    }
    if eff_now >= lease.expires_at_unix_s {
        return Err("lease expired".into());
    }
    if lease.remaining_uses == 0 {
        return Err("lease exhausted".into());
    }
    if &lease.schema_hash != schema_hash {
        return Err("lease schema_hash mismatch".into());
    }
    let exact_topic = format!("tool.{tool_name}");
    if !lease.exact_topics.iter().any(|t| t == &exact_topic) {
        return Err(format!("lease missing exact topic {exact_topic}"));
    }
    Ok(())
}

fn persist_op(wal: Option<&mut WalBacking>, op: &LeaseOp) -> Result<(), String> {
    let Some(w) = wal else {
        return Ok(());
    };
    let mut line = serde_json::to_vec(op).map_err(|e| format!("encode lease op: {e}"))?;
    line.push(b'\n');
    w.file
        .write_all(&line)
        .map_err(|e| format!("write lease wal: {e}"))?;
    w.file
        .sync_all()
        .map_err(|e| format!("sync lease wal: {e}"))?;
    sync_parent_dir(&w.path)
}

fn apply_op(leases: &mut BTreeMap<String, CapabilityLease>, op: LeaseOp) -> Result<(), String> {
    match op {
        LeaseOp::Mint(l) => {
            leases.insert(l.lease_id.clone(), l);
        }
        LeaseOp::Consume { lease_id } => {
            let entry = leases.get_mut(&lease_id).ok_or("unknown lease_id")?;
            if entry.remaining_uses == 0 {
                return Err("lease exhausted".into());
            }
            entry.remaining_uses -= 1;
        }
        LeaseOp::Revoke { lease_id } => {
            leases.remove(&lease_id);
        }
    }
    Ok(())
}
