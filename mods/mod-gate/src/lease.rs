use std::collections::BTreeMap;
use std::fs::File;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use skidact_auth::NodeId;

use crate::approval::CapabilityGrant;
use crate::wal::{append_wal_line, open_wal_append, read_wal_lines};

pub const MAX_LEASES: usize = 128;
pub const MAX_LEASE_USES: u32 = 256;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CapabilityLease {
    pub lease_id: String,
    pub peer_id: [u8; 32],
    pub exact_topics: Vec<String>,
    pub schema_hash: [u8; 32],
    #[serde(default)]
    pub args_hash: Option<[u8; 32]>,
    pub remaining_uses: u32,
    pub expires_at_unix_s: u64,
}

impl CapabilityLease {
    pub fn grant(&self) -> CapabilityGrant {
        CapabilityGrant {
            args_hash: self.args_hash,
            max_uses: self.remaining_uses,
            exp_unix_s: self.expires_at_unix_s,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum LeaseOp {
    Mint(CapabilityLease),
    Consume { lease_id: String },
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

/// Domain-agnostic capability lease store with optional `0600` fsync-before-consume JSONL WAL.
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
        let mut file = open_wal_append(&path)?;
        let mut leases = BTreeMap::new();
        let mut saw_ops = 0usize;
        read_wal_lines(&mut file, |line| {
            let op: LeaseOp =
                serde_json::from_str(line).map_err(|e| format!("corrupt lease wal: {e}"))?;
            saw_ops = saw_ops.saturating_add(1);
            apply_op(&mut leases, op)
        })?;
        let now_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let pre_len = leases.len();
        leases.retain(|_, l| l.expires_at_unix_s > now_s && l.remaining_uses > 0);
        if saw_ops > leases.len() || leases.len() < pre_len {
            let mut compacted = Vec::new();
            for l in leases.values() {
                let line = serde_json::to_vec(&LeaseOp::Mint(l.clone()))
                    .map_err(|e| format!("encode lease op: {e}"))?;
                compacted.extend_from_slice(&line);
                compacted.push(b'\n');
            }
            drop(file);
            #[cfg(unix)]
            skidact_auth::write_secret_file(&path, &compacted)
                .map_err(|e| format!("compact lease wal: {e}"))?;
            #[cfg(not(unix))]
            std::fs::write(&path, &compacted).map_err(|e| format!("compact lease wal: {e}"))?;
            file = open_wal_append(&path)?;
        }
        Ok(Self {
            state: Mutex::new(LeaseState {
                high_water_unix_s: now_s,
                leases,
                wal: Some(WalBacking { path, file }),
            }),
        })
    }

    pub fn can_mint(&self, expires_at_unix_s: u64, now_unix_s: u64) -> Result<(), String> {
        if expires_at_unix_s <= now_unix_s {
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
        Ok(())
    }

    /// Mints a lease while immediately consuming its first use in a single WAL fsync.
    pub fn mint_and_consume_first(
        &self,
        mut lease: CapabilityLease,
        now_unix_s: u64,
    ) -> Result<(), String> {
        if lease.remaining_uses == 0 || lease.remaining_uses > MAX_LEASE_USES {
            return Err("invalid lease use count".into());
        }
        if lease.expires_at_unix_s <= now_unix_s {
            return Err("lease already expired".into());
        }
        lease.remaining_uses = lease.remaining_uses.saturating_sub(1);
        if lease.remaining_uses == 0 {
            return Ok(());
        }
        self.mint(lease, now_unix_s)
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
        exact_topic: &str,
        schema_hash: &[u8; 32],
        args_hash: Option<[u8; 32]>,
        now_unix_s: u64,
    ) -> Result<(), String> {
        let mut g = self.state.lock().map_err(|_| "lease lock poisoned")?;
        g.high_water_unix_s = g.high_water_unix_s.max(now_unix_s);
        let eff_now = g.high_water_unix_s;
        let lease = g.leases.get(lease_id).ok_or("unknown lease_id")?;
        validate_lease_match(lease, peer, exact_topic, schema_hash, args_hash, eff_now)
    }

    /// Atomically fsyncs decrement to WAL BEFORE returning `Ok(remaining_after)`.
    pub fn consume(
        &self,
        lease_id: &str,
        peer: &NodeId,
        exact_topic: &str,
        schema_hash: &[u8; 32],
        args_hash: Option<[u8; 32]>,
        now_unix_s: u64,
    ) -> Result<u32, String> {
        let mut g = self.state.lock().map_err(|_| "lease lock poisoned")?;
        g.high_water_unix_s = g.high_water_unix_s.max(now_unix_s);
        let eff_now = g.high_water_unix_s;
        let lease = g.leases.get(lease_id).ok_or("unknown lease_id")?;
        validate_lease_match(lease, peer, exact_topic, schema_hash, args_hash, eff_now)?;
        let op = LeaseOp::Consume {
            lease_id: lease_id.to_string(),
        };
        persist_op(g.wal.as_mut(), &op)?;
        apply_op(&mut g.leases, op)?;
        Ok(g.leases.get(lease_id).map_or(0, |l| l.remaining_uses))
    }
}

fn validate_lease_match(
    lease: &CapabilityLease,
    peer: &NodeId,
    exact_topic: &str,
    schema_hash: &[u8; 32],
    args_hash: Option<[u8; 32]>,
    eff_now: u64,
) -> Result<(), String> {
    if lease.peer_id != peer.0 {
        return Err("lease peer mismatch".into());
    }
    if lease.expires_at_unix_s <= eff_now {
        return Err("lease expired".into());
    }
    if lease.remaining_uses == 0 {
        return Err("lease exhausted".into());
    }
    if &lease.schema_hash != schema_hash {
        return Err("lease schema_hash mismatch".into());
    }
    if let Some(expected_args) = lease.args_hash {
        if args_hash != Some(expected_args) {
            return Err("lease args_hash mismatch".into());
        }
    }
    if !lease.exact_topics.iter().any(|t| t == exact_topic) {
        return Err("lease scope mismatch".into());
    }
    Ok(())
}

fn persist_op(wal: Option<&mut WalBacking>, op: &LeaseOp) -> Result<(), String> {
    let Some(w) = wal else {
        return Ok(());
    };
    let line = serde_json::to_vec(op).map_err(|e| format!("encode lease op: {e}"))?;
    append_wal_line(&mut w.file, &w.path, &line)
}

fn apply_op(leases: &mut BTreeMap<String, CapabilityLease>, op: LeaseOp) -> Result<(), String> {
    match op {
        LeaseOp::Mint(lease) => {
            leases.insert(lease.lease_id.clone(), lease);
        }
        LeaseOp::Consume { lease_id } => {
            let l = leases.get_mut(&lease_id).ok_or("unknown lease_id")?;
            l.remaining_uses = l.remaining_uses.checked_sub(1).ok_or("lease exhausted")?;
        }
    }
    Ok(())
}
