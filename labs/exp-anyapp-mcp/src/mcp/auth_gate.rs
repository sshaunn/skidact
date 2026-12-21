use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;
use skidact_auth::{decode_hex, encode_hex, NodeId, RevocationSet, UnverifiedTicket, VerifyPolicy};
use skidact_wire::validate_topic_name;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolPolicy {
    RequireSessionCap,
    RequireOneTimeApproval,
}

pub fn canonical_json(v: &Value) -> String {
    match v {
        Value::Null => "{}".to_string(),
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_unstable_by(|a, b| a.0.cmp(b.0));
            let mut out = String::from("{");
            for (i, (k, val)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                let kj = serde_json::to_string(k).unwrap_or_else(|_| "\"\"".to_string());
                out.push_str(&kj);
                out.push(':');
                out.push_str(&canonical_json_inner(val));
            }
            out.push('}');
            out
        }
        other => canonical_json_inner(other),
    }
}

fn canonical_json_inner(v: &Value) -> String {
    match v {
        Value::Null => "null".to_string(),
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_unstable_by(|a, b| a.0.cmp(b.0));
            let mut out = String::from("{");
            for (i, (k, val)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                let kj = serde_json::to_string(k).unwrap_or_else(|_| "\"\"".to_string());
                out.push_str(&kj);
                out.push(':');
                out.push_str(&canonical_json_inner(val));
            }
            out.push('}');
            out
        }
        Value::Array(arr) => {
            let mut out = String::from("[");
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&canonical_json_inner(item));
            }
            out.push(']');
            out
        }
        scalar => serde_json::to_string(scalar).unwrap_or_else(|_| "null".to_string()),
    }
}

/// Returns `(exact_topic, sentinel_topic)` for `tool.<name>.<hex16>`, proving non-wildcard match.
pub fn approval_topic(name: &str, args: &Value) -> Result<(String, String), String> {
    let canon = canonical_json(args);
    let mut hasher = blake3::Hasher::new();
    hasher.update(name.as_bytes());
    hasher.update(&[0u8]);
    hasher.update(canon.as_bytes());
    let hash = hasher.finalize();
    let prefix = hash.as_bytes().first_chunk::<8>().ok_or("hash len")?;
    let hex16 = encode_hex(prefix);
    let sentinel = if hex16 == "0000000000000000" {
        "ffffffffffffffff"
    } else {
        "0000000000000000"
    };
    let exact = format!("tool.{name}.{hex16}");
    let sent = format!("tool.{name}.{sentinel}");
    if !validate_topic_name(&exact) || !validate_topic_name(&sent) {
        return Err("invalid tool topic name".into());
    }
    Ok((exact, sent))
}

pub struct ToolAuthGate {
    issuer_pk: [u8; 32],
    revocations: Arc<RevocationSet>,
}

impl ToolAuthGate {
    pub fn new(issuer_pk: [u8; 32], revocations: Arc<RevocationSet>) -> Self {
        Self {
            issuer_pk,
            revocations,
        }
    }

    pub fn authorize(
        &self,
        policy: ToolPolicy,
        origin: Option<NodeId>,
        tool_name: &str,
        args: &Value,
        ticket_hex: Option<&str>,
    ) -> Result<(), String> {
        let expected_subject = origin.map_or([0u8; 32], |id| id.0);
        let now_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());

        match policy {
            ToolPolicy::RequireSessionCap => {
                let raw = ticket_hex
                    .ok_or_else(|| format!("SESSION_CAP_REQUIRED tool=tool.{tool_name}"))?;
                let bytes = decode_hex(raw).map_err(|_| "invalid ticket hex".to_string())?;
                let uv =
                    UnverifiedTicket::decode(&bytes).map_err(|e| format!("bad ticket: {e:?}"))?;
                let vt = uv
                    .verify(
                        &self.issuer_pk,
                        &expected_subject,
                        now_s,
                        &VerifyPolicy::default(),
                        &self.revocations,
                    )
                    .map_err(|e| format!("ticket denied: {e:?}"))?;
                let cap = format!("tool.{tool_name}");
                if !vt.can_pub(&cap) {
                    return Err(format!("missing capability {cap}"));
                }
                Ok(())
            }
            ToolPolicy::RequireOneTimeApproval => {
                let (exact, sentinel) = approval_topic(tool_name, args)?;
                let sub_hex = encode_hex(&expected_subject);
                let Some(raw) = ticket_hex else {
                    return Err(format!("APPROVAL_REQUIRED tool={exact} subject={sub_hex}"));
                };
                let bytes =
                    decode_hex(raw).map_err(|_| "invalid approval ticket hex".to_string())?;
                let uv = UnverifiedTicket::decode(&bytes)
                    .map_err(|e| format!("bad approval ticket: {e:?}"))?;
                let vt = uv
                    .verify(
                        &self.issuer_pk,
                        &expected_subject,
                        now_s,
                        &VerifyPolicy {
                            max_ttl_s: 60,
                            ..Default::default()
                        },
                        &self.revocations,
                    )
                    .map_err(|e| format!("approval denied: {e:?}"))?;
                if !vt.is_one_time() {
                    return Err("approval ticket must set FLAG_ONE_TIME".into());
                }
                if !vt.can_pub(&exact) || vt.can_pub(&sentinel) {
                    return Err(format!("approval must bind exact topic {exact}"));
                }
                Ok(())
            }
        }
    }
}
