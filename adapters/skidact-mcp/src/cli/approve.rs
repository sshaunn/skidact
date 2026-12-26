use std::sync::Arc;

use crate::mcp::net_helpers::call_json;
use crate::mcp::wire::{ApprovalDecision, ApprovalInspect, ApprovalRpcReq, ApprovalRpcRes};
use crate::now_unix_s;
use skidact_core::auth::{
    FLAG_ONE_TIME, NodeId, NodeKeypair, UnverifiedTicket, encode_hex, random_ticket_id,
};
use skidact_core::canonical::{action_digest, action_topic, canonicalize_json_str, schema_hash};
use skidact_net::PeerLink;

pub struct ApprovalClient {
    link: Arc<PeerLink>,
}

impl ApprovalClient {
    pub fn new(link: Arc<PeerLink>) -> Self {
        Self { link }
    }

    async fn roundtrip<T>(
        &self,
        req: &ApprovalRpcReq,
        unexpected: &'static str,
        extract: impl FnOnce(ApprovalRpcRes) -> Option<T>,
    ) -> Result<T, String> {
        match call_json(&self.link, "skidact.approval", req).await? {
            ApprovalRpcRes::Err { message } => Err(message),
            res => extract(res).ok_or_else(|| unexpected.to_string()),
        }
    }

    pub async fn list_pending(&self) -> Result<Vec<ApprovalInspect>, String> {
        self.roundtrip(
            &ApprovalRpcReq::ListPending,
            "unexpected approval list response",
            |res| match res {
                ApprovalRpcRes::PendingList { items } => Some(items),
                _ => None,
            },
        )
        .await
    }

    pub async fn inspect(&self, approval_id: &str) -> Result<ApprovalInspect, String> {
        self.roundtrip(
            &ApprovalRpcReq::Inspect {
                approval_id: approval_id.to_string(),
            },
            "unexpected inspect response",
            |res| match res {
                ApprovalRpcRes::Inspect { item } => Some(item),
                _ => None,
            },
        )
        .await
    }

    pub async fn submit_decision(
        &self,
        approval_id: &str,
        decision: ApprovalDecision,
    ) -> Result<(), String> {
        self.roundtrip(
            &ApprovalRpcReq::SubmitDecision {
                approval_id: approval_id.to_string(),
                decision,
            },
            "unexpected decision response",
            |res| matches!(res, ApprovalRpcRes::DecisionAccepted).then_some(()),
        )
        .await
    }
}

/// Strictly validates raw `ApprovalInspect` fields locally (zero blind signing),
/// renders a BiDi/ANSI-sanitized summary, and recomputes the exact 256-bit action topic.
pub fn validate_and_render_inspect(item: &ApprovalInspect) -> Result<(String, String), String> {
    let computed_sh = schema_hash(&item.input_schema_canon).map_err(|e| e.to_string())?;
    if encode_hex(&computed_sh) != item.schema_hash_hex {
        return Err("schema_hash mismatch between host digest and input_schema_canon".into());
    }

    let args_canon =
        canonicalize_json_str(&item.canon_args).map_err(|e| format!("invalid args json: {e}"))?;
    let args_val: serde_json::Value =
        serde_json::from_str(&args_canon).map_err(|e| format!("invalid args json: {e}"))?;
    let peer = NodeId::from_hex(&item.peer_id_hex).map_err(|e| format!("bad peer_id: {e}"))?;

    let d = action_digest(
        &peer,
        &item.tool_name,
        &computed_sh,
        &args_canon,
        &item.approval_id,
    )
    .map_err(|e| format!("StrictJsonError: {e}"))?;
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
    sanitize_display(s).replace(['\n', '\r', '\t'], " ")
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
    let now_s = now_unix_s()?;
    if now_s >= item.expires_at_unix_s {
        return Err("approval request already expired".to_string());
    }
    let exp = now_s.saturating_add(120).min(item.expires_at_unix_s);
    let tid = random_ticket_id().map_err(|e| format!("rng: {e}"))?;
    let raw = UnverifiedTicket::issue(
        approver_kp,
        subject,
        tid,
        now_s,
        exp,
        FLAG_ONE_TIME,
        vec![topic.to_string()],
    )
    .map_err(|e| format!("issue ticket: {e}"))?;
    Ok(ApprovalDecision::Approve {
        ticket_hex: encode_hex(raw.expose_bytes()),
    })
}
