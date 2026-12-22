use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use mod_mcp::{
    action_digest, action_topic, canonicalize_jcs, lease_digest, lease_topic,
    parse_strict_jcs_json, schema_hash, ApprovalDecision, ApprovalInspect, ApprovalRpcReq,
    ApprovalRpcRes,
};
use mod_net::PeerLink;
use serde_json::json;
use skidact_auth::{
    decode_hex, encode_hex, random_ticket_id, NodeId, NodeKeypair, UnverifiedTicket, FLAG_ONE_TIME,
};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

const AUTH_HOOK_TIMEOUT: Duration = Duration::from_secs(30);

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
            .call("skidact.approval", Bytes::from(payload))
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
/// renders a BiDi/ANSI-sanitized summary, and recomputes the exact 256-bit topic.
pub fn validate_and_render_inspect(
    item: &ApprovalInspect,
    lease_uses: Option<u32>,
) -> Result<(String, String), String> {
    let schema_val = parse_strict_jcs_json(&item.input_schema_jcs)
        .map_err(|e| format!("invalid schema jcs: {e}"))?;
    let computed_sh = schema_hash(&schema_val).map_err(|e| e.to_string())?;
    let expected_sh = encode_hex(&computed_sh);
    if expected_sh != item.schema_hash_hex {
        return Err("schema_hash mismatch between host digest and input_schema_jcs".into());
    }

    let args_val =
        parse_strict_jcs_json(&item.jcs_args).map_err(|e| format!("invalid args jcs: {e}"))?;
    let args_canon = canonicalize_jcs(&args_val).map_err(|e| e.to_string())?;
    let peer = NodeId::from_hex(&item.peer_id_hex).map_err(|e| format!("bad peer_id: {e}"))?;
    let sh_bytes: [u8; 32] = decode_hex(&item.schema_hash_hex)
        .map_err(|e| format!("bad schema_hash_hex: {e}"))?
        .try_into()
        .map_err(|_| "bad schema_hash len".to_string())?;

    let topic = match lease_uses {
        None => {
            let d = action_digest(
                &peer,
                &item.tool_name,
                &sh_bytes,
                &args_canon,
                &item.approval_id,
            );
            action_topic(&d)
        }
        Some(max_uses) => {
            let d = lease_digest(
                &peer,
                &sh_bytes,
                max_uses,
                item.expires_at_unix_s,
                &item.approval_id,
                &[format!("tool.{}", item.tool_name)],
            );
            lease_topic(&d)
        }
    };

    let pretty_args = serde_json::to_string_pretty(&args_val).unwrap_or(args_canon);
    let rendered = format!(
        "=== SKIDACT APPROVAL ===\nid: {}\ntool: {}\npeer: {}\nschema_hash: {}\nexpires_unix: {}\nmode: {}\nargs:\n{}\n",
        sanitize_display(&item.approval_id),
        sanitize_display(&item.tool_name),
        sanitize_display(&item.peer_id_hex),
        sanitize_display(&item.schema_hash_hex),
        item.expires_at_unix_s,
        lease_uses.map_or_else(|| "one_time".to_string(), |n| format!("lease(max_uses={n})")),
        sanitize_display(&pretty_args),
    );
    Ok((rendered, topic))
}

fn sanitize_display(s: &str) -> String {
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
            '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}'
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

/// Runs an external hardware/biometric verification hook (`env_clear`, stdin JSON, 30s timeout).
pub async fn run_auth_hook(
    hook_exe: &Path,
    approval_id: &str,
    tool_name: &str,
    topic: &str,
) -> Result<(), String> {
    let mut child = Command::new(hook_exe);
    crate::notify::apply_safe_hook_env(&mut child);
    let mut child = child
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("spawn auth-hook: {e}"))?;
    let payload = serde_json::to_vec(&json!({
        "approval_id": approval_id,
        "tool_name": tool_name,
        "topic": topic
    }))
    .map_err(|e| e.to_string())?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(&payload)
            .await
            .map_err(|e| format!("write auth-hook stdin: {e}"))?;
    }
    let out = tokio::time::timeout(AUTH_HOOK_TIMEOUT, child.wait_with_output())
        .await
        .map_err(|_| "auth-hook timed out".to_string())?
        .map_err(|e| format!("auth-hook wait: {e}"))?;
    if !out.status.success() {
        let msg = String::from_utf8_lossy(&out.stderr);
        return Err(format!("auth-hook denied ({}): {}", out.status, msg.trim()));
    }
    Ok(())
}

pub fn sign_approval_decision(
    approver_kp: &NodeKeypair,
    item: &ApprovalInspect,
    topic: &str,
    lease_uses: Option<u32>,
) -> Result<ApprovalDecision, String> {
    let subject = NodeId::from_hex(&item.peer_id_hex).map_err(|e| format!("bad peer: {e}"))?;
    let now_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let exp = now_s.saturating_add(120);
    let raw = UnverifiedTicket::issue(
        approver_kp,
        subject.0,
        random_ticket_id(),
        now_s,
        exp,
        FLAG_ONE_TIME,
        vec![topic.to_string()],
        vec![],
    )
    .map_err(|e| format!("issue ticket: {e}"))?;
    let ticket_hex = encode_hex(&raw);
    Ok(match lease_uses {
        None => ApprovalDecision::ApproveAction { ticket_hex },
        Some(max_uses) => ApprovalDecision::ApproveLease {
            ticket_hex,
            max_uses,
            lease_exp_unix_s: item.expires_at_unix_s,
        },
    })
}
