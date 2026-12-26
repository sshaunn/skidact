use std::sync::Arc;

use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::mcp::registry::{ToolRegistry, ToolRisk};
use crate::mcp::wire::{
    ApprovalChallenge, ApprovalDecision, ApprovalInspect, ApprovalRpcReq, ApprovalRpcRes,
    McpRpcReq, McpRpcRes, ToolDefWire,
};
use crate::now_unix_s;
use skidact_core::SecretBytes;
use skidact_core::auth::{NodeId, decode_hex, encode_hex};
use skidact_core::canonical::{action_digest, action_topic, canonicalize_json_str};
use skidact_core::gate::{
    ApprovalVerifier, MAX_APPROVAL_TTL_S, PendingApproval, PendingApprovalStore,
};

#[derive(Debug, Clone)]
struct McpApprovalMeta {
    pub input_schema_canon: String,
    pub canon_args: String,
    pub args_value: Value,
}

pub type OnPendingCb = Arc<dyn Fn(&str, &str) + Send + Sync>;

pub struct McpHost {
    registry: ToolRegistry,
    verifier: Arc<ApprovalVerifier>,
    pending: PendingApprovalStore<McpApprovalMeta>,
    on_pending: Option<OnPendingCb>,
}

impl McpHost {
    pub fn new(
        registry: ToolRegistry,
        verifier: Arc<ApprovalVerifier>,
        on_pending: Option<OnPendingCb>,
    ) -> Self {
        Self {
            registry,
            verifier,
            pending: PendingApprovalStore::default(),
            on_pending,
        }
    }

    pub async fn handle_mcp_rpc(&self, origin: NodeId, body: &[u8]) -> Result<Vec<u8>, String> {
        let req: McpRpcReq = decode_strict_rpc(body, "bad mcp rpc request")?;
        let res = match req {
            McpRpcReq::ListTools => McpRpcRes::Tools {
                tools: self
                    .registry
                    .defs()
                    .map(|d| ToolDefWire {
                        name: d.name.clone(),
                        description: d.description.clone(),
                        input_schema: d.input_schema.clone(),
                    })
                    .collect(),
            },
            McpRpcReq::Call { name, arguments } => self
                .handle_call(origin, name, arguments)
                .await
                .unwrap_or_else(|message| McpRpcRes::Err { message }),
            McpRpcReq::ExecuteApproved { approval_id } => self
                .handle_execute_approved(origin, &approval_id)
                .await
                .unwrap_or_else(|message| McpRpcRes::Err { message }),
        };
        serde_json::to_vec(&res).map_err(|e| e.to_string())
    }

    pub async fn handle_approval_rpc(
        &self,
        origin: NodeId,
        body: &[u8],
    ) -> Result<Vec<u8>, String> {
        if !self.verifier.is_approver(&origin) {
            let res = ApprovalRpcRes::Err {
                message: "AuthDenied: origin is not a registered approver_pk".into(),
            };
            return serde_json::to_vec(&res).map_err(|e| e.to_string());
        }
        let req: ApprovalRpcReq = decode_strict_rpc(body, "bad approval req")?;
        let now_s = match now_unix_s() {
            Ok(s) => s,
            Err(message) => {
                return serde_json::to_vec(&ApprovalRpcRes::Err { message })
                    .map_err(|e| e.to_string());
            }
        };
        let res = match req {
            ApprovalRpcReq::ListPending => match self.pending.list_pending(now_s) {
                Ok(items) => ApprovalRpcRes::PendingList {
                    items: items.into_iter().map(to_inspect).collect(),
                },
                Err(e) => ApprovalRpcRes::Err {
                    message: e.to_string(),
                },
            },
            ApprovalRpcReq::Inspect { approval_id } => {
                match self.pending.get(&approval_id, now_s) {
                    Ok(Some(p)) => ApprovalRpcRes::Inspect {
                        item: to_inspect(p),
                    },
                    Ok(None) => ApprovalRpcRes::Err {
                        message: "ApprovalNotFound".into(),
                    },
                    Err(e) => ApprovalRpcRes::Err {
                        message: e.to_string(),
                    },
                }
            }
            ApprovalRpcReq::SubmitDecision {
                approval_id,
                decision,
            } => match self.submit_decision(&approval_id, decision, now_s) {
                Ok(()) => ApprovalRpcRes::DecisionAccepted,
                Err(message) => ApprovalRpcRes::Err { message },
            },
        };
        serde_json::to_vec(&res).map_err(|e| e.to_string())
    }

    fn submit_decision(
        &self,
        approval_id: &str,
        decision: ApprovalDecision,
        now_s: u64,
    ) -> Result<(), String> {
        let p = self
            .pending
            .get(approval_id, now_s)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "ApprovalNotFound".to_string())?;
        match decision {
            ApprovalDecision::Deny => self
                .pending
                .set_denied(approval_id, now_s)
                .map_err(|e| e.to_string()),
            ApprovalDecision::Approve { ticket_hex } => {
                let raw = decode_hex(&ticket_hex).map_err(|_| "bad ticket_hex".to_string())?;
                let topic = approval_topic(&p)?;
                let approved = self
                    .verifier
                    .dry_run_verify(&raw, &p.peer_id(), &topic, now_s)
                    .map_err(|e| e.to_string())?;
                self.pending
                    .set_approved(approval_id, raw, approved.approver_id(), now_s)
                    .map_err(|e| e.to_string())
            }
        }
    }

    async fn handle_call(
        &self,
        origin: NodeId,
        name: String,
        arguments: Value,
    ) -> Result<McpRpcRes, String> {
        let handler = self
            .registry
            .get(&name)
            .cloned()
            .ok_or_else(|| format!("UnknownTool: {name}"))?;
        let raw_args =
            serde_json::to_string(&arguments).map_err(|e| format!("StrictJsonError: {e}"))?;
        let canon_args =
            canonicalize_json_str(&raw_args).map_err(|e| format!("StrictJsonError: {e}"))?;
        let def = handler.def().clone();
        if def.risk == ToolRisk::ReadOnly {
            handler
                .check_preconditions(&arguments)
                .await
                .map_err(|e| format!("PreconditionFailed: {e}"))?;
            let result = handler.execute(arguments).await?;
            return Ok(McpRpcRes::Ok { result });
        }

        let now_s = now_unix_s()?;
        let approval_id = PendingApprovalStore::<McpApprovalMeta>::new_approval_id()
            .map_err(|e| e.to_string())?;
        let expires_at = now_s.saturating_add(MAX_APPROVAL_TTL_S);
        let digest = action_digest(&origin, &name, &def.schema_hash, &canon_args, &approval_id)
            .map_err(|e| format!("StrictJsonError: {e}"))?;
        let challenge = ApprovalChallenge {
            approval_id: approval_id.clone(),
            tool_name: name.clone(),
            action_digest_hex: encode_hex(&digest),
            expires_at_unix_s: expires_at,
        };
        let item = PendingApproval::new(
            approval_id.clone(),
            origin,
            name.clone(),
            def.schema_hash,
            expires_at,
            McpApprovalMeta {
                input_schema_canon: def.input_schema_canon,
                canon_args,
                args_value: arguments,
            },
        );
        self.pending
            .insert(item, now_s)
            .map_err(|e| e.to_string())?;
        if let Some(ref cb) = self.on_pending {
            cb(&approval_id, &name);
        }
        Ok(McpRpcRes::PendingApproval { challenge })
    }

    async fn handle_execute_approved(
        &self,
        origin: NodeId,
        approval_id: &str,
    ) -> Result<McpRpcRes, String> {
        let now_s = now_unix_s()?;
        let lease = self
            .pending
            .try_begin_execute(approval_id, &origin, now_s)
            .map_err(|e| e.to_string())?;
        let item = lease.approval().clone();
        let mut exec_guard = ExecutingGuard {
            pending: &self.pending,
            approval_id: approval_id.to_string(),
            state: GuardState::Armed(lease.ticket_secret().clone(), lease.approver_id()),
        };
        let handler = self
            .registry
            .get(item.action_name())
            .cloned()
            .ok_or_else(|| "UnknownTool".to_string())?;
        if handler.def().schema_hash != *item.schema_hash() {
            return Err("SchemaMismatch: tool schema changed after approval".into());
        }
        let expected_topic = approval_topic(&item)?;
        self.verifier
            .dry_run_verify(exec_guard.ticket(), &item.peer_id(), &expected_topic, now_s)
            .map_err(|e| e.to_string())?;
        handler
            .check_preconditions(&item.meta().args_value)
            .await
            .map_err(|e| format!("PreconditionFailed: {e}"))?;
        let burn_now = now_unix_s()?;
        self.verifier
            .verify_and_burn(
                exec_guard.ticket(),
                &item.peer_id(),
                &expected_topic,
                burn_now,
            )
            .map_err(|e| e.to_string())?;
        exec_guard.state = GuardState::Burned;
        let result = handler.execute(item.into_meta().args_value).await?;
        exec_guard.state = GuardState::Disarmed;
        self.pending
            .remove_completed(approval_id)
            .map_err(|e| e.to_string())?;
        Ok(McpRpcRes::Ok { result })
    }
}

fn decode_strict_rpc<T: DeserializeOwned>(body: &[u8], label: &str) -> Result<T, String> {
    let body_str = core::str::from_utf8(body).map_err(|_| "non-utf8 rpc body".to_string())?;
    let canon = canonicalize_json_str(body_str).map_err(|e| format!("strict json: {e}"))?;
    serde_json::from_str(&canon).map_err(|e| format!("{label}: {e}"))
}

fn approval_topic(p: &PendingApproval<McpApprovalMeta>) -> Result<String, String> {
    let d = action_digest(
        &p.peer_id(),
        p.action_name(),
        p.schema_hash(),
        &p.meta().canon_args,
        p.approval_id(),
    )
    .map_err(|e| format!("StrictJsonError: {e}"))?;
    Ok(action_topic(&d))
}

enum GuardState {
    Armed(SecretBytes, NodeId),
    Burned,
    Disarmed,
}

struct ExecutingGuard<'a> {
    pending: &'a PendingApprovalStore<McpApprovalMeta>,
    approval_id: String,
    state: GuardState,
}

impl ExecutingGuard<'_> {
    fn ticket(&self) -> &[u8] {
        match &self.state {
            GuardState::Armed(t, _) => t.expose_bytes(),
            _ => &[],
        }
    }
}

impl Drop for ExecutingGuard<'_> {
    fn drop(&mut self) {
        match std::mem::replace(&mut self.state, GuardState::Disarmed) {
            GuardState::Armed(ticket, approver_pk) => {
                let _ = self
                    .pending
                    .revert_to_approved(&self.approval_id, ticket, approver_pk);
            }
            GuardState::Burned => {
                let _ = self.pending.remove_completed(&self.approval_id);
            }
            GuardState::Disarmed => {}
        }
    }
}

fn to_inspect(p: PendingApproval<McpApprovalMeta>) -> ApprovalInspect {
    let approval_id = p.approval_id().to_owned();
    let peer_id_hex = p.peer_id().to_hex();
    let tool_name = p.action_name().to_owned();
    let schema_hash_hex = encode_hex(p.schema_hash());
    let expires_at_unix_s = p.expires_at_unix_s();
    let meta = p.into_meta();
    ApprovalInspect {
        approval_id,
        peer_id_hex,
        tool_name,
        schema_hash_hex,
        input_schema_canon: meta.input_schema_canon,
        canon_args: meta.canon_args,
        expires_at_unix_s,
    }
}
