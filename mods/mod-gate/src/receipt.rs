use core::fmt;
use std::fs::File;
use std::path::PathBuf;
use std::sync::Mutex;

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use skidact_auth::{decode_hex, encode_hex, NodeKeypair};

use crate::wal::{append_wal_line, open_wal_append, read_wal_lines};

const RECEIPT_DOMAIN: &[u8] = b"skidact.receipt.v1\0";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceiptError {
    Malformed(String),
    BrokenChain { seq: u64 },
    BadSignature { seq: u64 },
    Io(String),
}

impl fmt::Display for ReceiptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for ReceiptError {}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExecutionReceipt {
    pub seq: u64,
    pub prev_hash: String,
    pub ts_unix_s: u64,
    pub origin_node_id: String,
    pub tool_name: String,
    pub schema_hash: String,
    pub args_hash: String,
    pub approver_pk: Option<String>,
    pub ticket_id: Option<String>,
    pub pre_state_hash: Option<String>,
    pub post_state_hash: Option<String>,
    pub result_hash: String,
    pub host_sig: String,
}

impl ExecutionReceipt {
    fn signing_bytes(&self) -> Vec<u8> {
        let mut h = blake3::Hasher::new();
        h.update(RECEIPT_DOMAIN);
        h.update(&self.seq.to_le_bytes());
        h.update(self.prev_hash.as_bytes());
        h.update(&[0]);
        h.update(&self.ts_unix_s.to_le_bytes());
        h.update(self.origin_node_id.as_bytes());
        h.update(&[0]);
        h.update(self.tool_name.as_bytes());
        h.update(&[0]);
        h.update(self.schema_hash.as_bytes());
        h.update(&[0]);
        h.update(self.args_hash.as_bytes());
        h.update(&[0]);
        hash_opt_str(&mut h, self.approver_pk.as_deref());
        hash_opt_str(&mut h, self.ticket_id.as_deref());
        hash_opt_str(&mut h, self.pre_state_hash.as_deref());
        hash_opt_str(&mut h, self.post_state_hash.as_deref());
        h.update(self.result_hash.as_bytes());
        h.finalize().as_bytes().to_vec()
    }
}

fn hash_opt_str(h: &mut blake3::Hasher, v: Option<&str>) {
    match v {
        None => {
            h.update(&[0]);
        }
        Some(s) => {
            h.update(&[1]);
            h.update(s.as_bytes());
            h.update(&[0]);
        }
    }
}

pub struct ReceiptInput {
    pub ts_unix_s: u64,
    pub origin_node_id: [u8; 32],
    pub tool_name: String,
    pub schema_hash: [u8; 32],
    pub args_hash: [u8; 32],
    pub approver_pk: Option<[u8; 32]>,
    pub ticket_id: Option<[u8; 16]>,
    pub pre_state_hash: Option<[u8; 32]>,
    pub post_state_hash: Option<[u8; 32]>,
    pub result_hash: [u8; 32],
}

struct LogBacking {
    path: PathBuf,
    file: File,
}

struct LogState {
    next_seq: u64,
    tail_hash: String,
    file: Option<LogBacking>,
}

/// Append-only, Ed25519-signed, hash-chained JSONL execution receipt log (O(1) RAM).
pub struct ExecutionReceiptLog {
    host_kp: NodeKeypair,
    state: Mutex<LogState>,
}

impl ExecutionReceiptLog {
    pub fn in_memory(host_kp: NodeKeypair) -> Self {
        Self {
            host_kp,
            state: Mutex::new(LogState {
                next_seq: 0,
                tail_hash: encode_hex(&[0u8; 32]),
                file: None,
            }),
        }
    }

    pub fn open(path: impl Into<PathBuf>, host_kp: NodeKeypair) -> Result<Self, ReceiptError> {
        let path = path.into();
        let mut file = open_wal_append(&path).map_err(ReceiptError::Io)?;
        let vk = VerifyingKey::from_bytes(&host_kp.id().0)
            .map_err(|e| ReceiptError::Malformed(format!("bad host_pk: {e}")))?;
        let mut tail_hash = encode_hex(&[0u8; 32]);
        let mut next_seq = 0u64;
        read_wal_lines(&mut file, |line| {
            let rec: ExecutionReceipt = serde_json::from_str(line).map_err(|e| e.to_string())?;
            if rec.seq != next_seq || rec.prev_hash != tail_hash {
                return Err(format!("broken chain at seq {}", rec.seq));
            }
            let sig_bytes: [u8; 64] = decode_hex(&rec.host_sig)
                .map_err(|e| format!("bad sig hex: {e}"))?
                .try_into()
                .map_err(|_| format!("bad sig len at seq {}", rec.seq))?;
            let sig = Signature::from_bytes(&sig_bytes);
            vk.verify_strict(&rec.signing_bytes(), &sig)
                .map_err(|_| format!("bad sig at seq {}", rec.seq))?;
            tail_hash = encode_hex(blake3::hash(line.as_bytes()).as_bytes());
            next_seq = next_seq.saturating_add(1);
            Ok(())
        })
        .map_err(ReceiptError::Malformed)?;
        Ok(Self {
            host_kp,
            state: Mutex::new(LogState {
                next_seq,
                tail_hash,
                file: Some(LogBacking { path, file }),
            }),
        })
    }

    pub fn append(&self, input: ReceiptInput) -> Result<ExecutionReceipt, ReceiptError> {
        let mut g = self
            .state
            .lock()
            .map_err(|_| ReceiptError::Io("receipt lock poisoned".into()))?;
        let mut rec = ExecutionReceipt {
            seq: g.next_seq,
            prev_hash: g.tail_hash.clone(),
            ts_unix_s: input.ts_unix_s,
            origin_node_id: encode_hex(&input.origin_node_id),
            tool_name: input.tool_name,
            schema_hash: encode_hex(&input.schema_hash),
            args_hash: encode_hex(&input.args_hash),
            approver_pk: input.approver_pk.map(|k| encode_hex(&k)),
            ticket_id: input.ticket_id.map(|t| encode_hex(&t)),
            pre_state_hash: input.pre_state_hash.map(|h| encode_hex(&h)),
            post_state_hash: input.post_state_hash.map(|h| encode_hex(&h)),
            result_hash: encode_hex(&input.result_hash),
            host_sig: String::new(),
        };
        let sig = self.host_kp.sign(&rec.signing_bytes());
        rec.host_sig = encode_hex(&sig);
        let line = serde_json::to_vec(&rec).map_err(|e| ReceiptError::Malformed(e.to_string()))?;
        if let Some(ref mut backing) = g.file {
            append_wal_line(&mut backing.file, &backing.path, &line).map_err(ReceiptError::Io)?;
        }
        g.tail_hash = encode_hex(blake3::hash(&line).as_bytes());
        g.next_seq = g.next_seq.saturating_add(1);
        Ok(rec)
    }
}

pub fn verify_receipt_chain(jsonl: &str, host_pk: &[u8; 32]) -> Result<usize, ReceiptError> {
    let vk = VerifyingKey::from_bytes(host_pk)
        .map_err(|e| ReceiptError::Malformed(format!("bad host_pk: {e}")))?;
    let mut expected_prev = encode_hex(&[0u8; 32]);
    let mut expected_seq = 0u64;
    let mut count = 0usize;
    for line in jsonl.lines().filter(|l| !l.trim().is_empty()) {
        let rec: ExecutionReceipt =
            serde_json::from_str(line).map_err(|e| ReceiptError::Malformed(e.to_string()))?;
        if rec.seq != expected_seq || rec.prev_hash != expected_prev {
            return Err(ReceiptError::BrokenChain { seq: rec.seq });
        }
        let sig_bytes: [u8; 64] = decode_hex(&rec.host_sig)
            .map_err(|e| ReceiptError::Malformed(format!("bad sig hex: {e}")))?
            .try_into()
            .map_err(|_| ReceiptError::BadSignature { seq: rec.seq })?;
        let sig = Signature::from_bytes(&sig_bytes);
        vk.verify_strict(&rec.signing_bytes(), &sig)
            .map_err(|_| ReceiptError::BadSignature { seq: rec.seq })?;
        expected_prev = encode_hex(blake3::hash(line.as_bytes()).as_bytes());
        expected_seq = expected_seq.saturating_add(1);
        count += 1;
    }
    Ok(count)
}
