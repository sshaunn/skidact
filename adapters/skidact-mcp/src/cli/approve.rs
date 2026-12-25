use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::mcp::strict_json::{
    action_digest, action_topic, canonicalize_json, parse_strict_json, schema_hash,
};
use crate::mcp::wire::{ApprovalDecision, ApprovalInspect, ApprovalRpcReq, ApprovalRpcRes};
use skidact_core::auth::{
    decode_hex, encode_hex, random_ticket_id, NodeId, NodeKeypair, UnverifiedTicket, FLAG_ONE_TIME,
};
use skidact_net::PeerLink;

pub struct ApprovalClient {
    link: Arc<PeerLink>,
}

impl ApprovalClient {
    pub fn new(link: Arc<PeerLink>) -> Self {
        Self { link }
    }

    async fn roundtrip(&self, req: &ApprovalRpcReq) -> Result<ApprovalRpcRes, String> {
        let payload = serde_json::to_vec(req).map_err(|e| e.to_string())?;
        let raw = self
            .link
            .call("skidact.approval", payload)
            .await
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&raw).map_err(|e| e.to_string())
    }

    pub async fn list_pending(&self) -> Result<Vec<ApprovalInspect>, String> {
        match self.roundtrip(&ApprovalRpcReq::ListPending).await? {
            ApprovalRpcRes::PendingList { items } => Ok(items),
            ApprovalRpcRes::Err { message } => Err(message),
            _ => Err("unexpected approval list response".into()),
        }
    }

    pub async fn inspect(&self, approval_id: &str) -> Result<ApprovalInspect, String> {
        match self
            .roundtrip(&ApprovalRpcReq::Inspect {
                approval_id: approval_id.to_string(),
            })
            .await?
        {
            ApprovalRpcRes::Inspect { item } => Ok(item),
            ApprovalRpcRes::Err { message } => Err(message),
            _ => Err("unexpected inspect response".into()),
        }
    }

    pub async fn submit_decision(
        &self,
        approval_id: &str,
        decision: ApprovalDecision,
    ) -> Result<(), String> {
        match self
            .roundtrip(&ApprovalRpcReq::SubmitDecision {
                approval_id: approval_id.to_string(),
                decision,
            })
            .await?
        {
            ApprovalRpcRes::DecisionAccepted => Ok(()),
            ApprovalRpcRes::Err { message } => Err(message),
            _ => Err("unexpected decision response".into()),
        }
    }
}

/// Strictly validates raw `ApprovalInspect` fields locally (zero blind signing),
/// renders a BiDi/ANSI-sanitized summary, and recomputes the exact 256-bit action topic.
pub fn validate_and_render_inspect(item: &ApprovalInspect) -> Result<(String, String), String> {
    let schema_val = parse_strict_json(&item.input_schema_canon)
        .map_err(|e| format!("invalid schema json: {e}"))?;
    let computed_sh = schema_hash(&schema_val).map_err(|e| e.to_string())?;
    let expected_sh = encode_hex(&computed_sh);
    if expected_sh != item.schema_hash_hex {
        return Err("schema_hash mismatch between host digest and input_schema_canon".into());
    }

    let args_val =
        parse_strict_json(&item.canon_args).map_err(|e| format!("invalid args json: {e}"))?;
    let args_canon = canonicalize_json(&args_val).map_err(|e| e.to_string())?;
    let peer = NodeId::from_hex(&item.peer_id_hex).map_err(|e| format!("bad peer_id: {e}"))?;
    let sh_bytes: [u8; 32] = decode_hex(&item.schema_hash_hex)
        .map_err(|e| format!("bad schema_hash_hex: {e}"))?
        .try_into()
        .map_err(|_| "bad schema_hash len".to_string())?;

    let d = action_digest(
        &peer,
        &item.tool_name,
        &sh_bytes,
        &args_canon,
        &item.approval_id,
    );
    let topic = action_topic(&d);
    let pretty_args = serde_json::to_string_pretty(&args_val).unwrap_or(args_canon);
    let rendered = format!(
        "=== SKIDACT APPROVAL ===\nid: {}\ntool: {}\npeer: {}\nschema_hash: {}\nexpires_unix: {}\nmode: one_time\nargs:\n{}\n",
        sanitize_single_line(&item.approval_id),
        sanitize_single_line(&item.tool_name),
        sanitize_single_line(&item.peer_id_hex),
        sanitize_single_line(&item.schema_hash_hex),
        item.expires_at_unix_s,
        sanitize_display(&pretty_args),
    );
    Ok((rendered, topic))
}

fn sanitize_single_line(s: &str) -> String {
    sanitize_display(s)
        .chars()
        .map(|c| {
            if matches!(c, '\n' | '\r' | '\t') {
                ' '
            } else {
                c
            }
        })
        .collect()
}

pub fn sanitize_display(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if chars.peek() == Some(&'[') {
                let _ = chars.next();
                for esc in chars.by_ref() {
                    if ('@'..='~').contains(&esc) {
                        break;
                    }
                }
            }
            continue;
        }
        if matches!(
            c,
            '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}' | '\u{061C}'
        ) {
            continue;
        }
        if c.is_control() && c != '\n' && c != '\t' {
            continue;
        }
        out.push(c);
    }
    out
}

pub fn sign_approval_decision(
    approver_kp: &NodeKeypair,
    item: &ApprovalInspect,
    topic: &str,
) -> Result<ApprovalDecision, String> {
    let subject = NodeId::from_hex(&item.peer_id_hex).map_err(|e| format!("bad peer: {e}"))?;
    let now_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "system clock before unix epoch".to_string())?
        .as_secs();
    if now_s >= item.expires_at_unix_s {
        return Err("approval request already expired".to_string());
    }
    let exp = now_s.saturating_add(120).min(item.expires_at_unix_s);
    let raw = UnverifiedTicket::issue(
        approver_kp,
        subject.0,
        random_ticket_id(),
        now_s,
        exp,
        FLAG_ONE_TIME,
        vec![topic.to_string()],
    )
    .map_err(|e| format!("issue ticket: {e}"))?;
    Ok(ApprovalDecision::Approve {
        ticket_hex: encode_hex(&raw),
    })
}
