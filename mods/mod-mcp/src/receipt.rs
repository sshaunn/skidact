use core::fmt;
use std::fs::File;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::Mutex;

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use skidact_auth::{decode_hex, encode_hex, NodeKeypair};

use crate::lease::{open_secure_append, sync_parent_dir};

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
        h.update(self.approver_pk.as_deref().unwrap_or("").as_bytes());
        h.update(&[0]);
        h.update(self.ticket_id.as_deref().unwrap_or("").as_bytes());
        h.update(&[0]);
        h.update(self.pre_state_hash.as_deref().unwrap_or("").as_bytes());
        h.update(&[0]);
        h.update(self.post_state_hash.as_deref().unwrap_or("").as_bytes());
        h.update(&[0]);
        h.update(self.result_hash.as_bytes());
        h.finalize().as_bytes().to_vec()
    }

    pub fn entry_hash(&self) -> String {
        let json = serde_json::to_vec(self).unwrap_or_default();
        encode_hex(blake3::hash(&json).as_bytes())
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
    entries: Vec<ExecutionReceipt>,
    file: Option<LogBacking>,
}

/// Append-only, Ed25519-signed, hash-chained JSONL execution receipt log.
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
                entries: Vec::new(),
                file: None,
            }),
        }
    }

    pub fn open(path: impl Into<PathBuf>, host_kp: NodeKeypair) -> Result<Self, ReceiptError> {
        let path = path.into();
        let mut file = open_secure_append(&path).map_err(ReceiptError::Io)?;
        let mut raw = String::new();
        file.read_to_string(&mut raw)
            .map_err(|e| ReceiptError::Io(e.to_string()))?;
        let (next_seq, tail_hash, entries) = verify_and_collect(&raw, &host_kp.id().0)?;
        Ok(Self {
            host_kp,
            state: Mutex::new(LogState {
                next_seq,
                tail_hash,
                entries,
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
        let mut line =
            serde_json::to_vec(&rec).map_err(|e| ReceiptError::Malformed(e.to_string()))?;
        line.push(b'\n');
        if let Some(ref mut backing) = g.file {
            backing
                .file
                .write_all(&line)
                .map_err(|e| ReceiptError::Io(e.to_string()))?;
            backing
                .file
                .sync_all()
                .map_err(|e| ReceiptError::Io(e.to_string()))?;
            sync_parent_dir(&backing.path).map_err(ReceiptError::Io)?;
        }
        g.next_seq += 1;
        g.tail_hash = rec.entry_hash();
        g.entries.push(rec.clone());
        Ok(rec)
    }

    pub fn snapshot(&self) -> Vec<ExecutionReceipt> {
        self.state
            .lock()
            .map_or_else(|_| Vec::new(), |g| g.entries.clone())
    }
}

/// Offline verifier for a JSONL receipt file signed by `host_pk`.
pub fn verify_receipt_chain(raw_jsonl: &str, host_pk: &[u8; 32]) -> Result<usize, ReceiptError> {
    let (_, _, entries) = verify_and_collect(raw_jsonl, host_pk)?;
    Ok(entries.len())
}

fn verify_and_collect(
    raw_jsonl: &str,
    host_pk: &[u8; 32],
) -> Result<(u64, String, Vec<ExecutionReceipt>), ReceiptError> {
    if !raw_jsonl.is_empty() && !raw_jsonl.ends_with('\n') {
        return Err(ReceiptError::Malformed("truncated receipt tail".into()));
    }
    let vk = VerifyingKey::from_bytes(host_pk)
        .map_err(|_| ReceiptError::Malformed("invalid host_pk".into()))?;
    let mut expected_prev = encode_hex(&[0u8; 32]);
    let mut expected_seq = 0u64;
    let mut entries = Vec::new();
    for line in raw_jsonl.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let rec: ExecutionReceipt =
            serde_json::from_str(line).map_err(|e| ReceiptError::Malformed(e.to_string()))?;
        if rec.seq != expected_seq || rec.prev_hash != expected_prev {
            return Err(ReceiptError::BrokenChain { seq: rec.seq });
        }
        let sig_bytes =
            decode_hex(&rec.host_sig).map_err(|_| ReceiptError::BadSignature { seq: rec.seq })?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| ReceiptError::BadSignature { seq: rec.seq })?;
        vk.verify(&rec.signing_bytes(), &Signature::from_bytes(&sig_arr))
            .map_err(|_| ReceiptError::BadSignature { seq: rec.seq })?;
        expected_prev = rec.entry_hash();
        expected_seq += 1;
        entries.push(rec);
    }
    Ok((expected_seq, expected_prev, entries))
}
