use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;

use crate::mcp::registry::{ToolRegistry, ToolRisk};
use crate::mcp::strict_json::{action_digest, action_topic, canonicalize_json_str};
use crate::mcp::wire::{
    ApprovalChallenge, ApprovalDecision, ApprovalInspect, ApprovalRpcReq, ApprovalRpcRes,
    McpRpcReq, McpRpcRes, ToolDefWire,
};
use skidact_core::auth::{NodeId, decode_hex, encode_hex};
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

    fn now_s() -> Result<u64, String> {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .map_err(|_| "system clock before unix epoch".to_string())
    }

    pub async fn handle_mcp_rpc(&self, origin: NodeId, body: &[u8]) -> Result<Vec<u8>, String> {
        let body_str = core::str::from_utf8(body).map_err(|_| "non-utf8 rpc body".to_string())?;
        let canon = canonicalize_json_str(body_str).map_err(|e| format!("strict json: {e}"))?;
        let req: McpRpcReq =
            serde_json::from_str(&canon).map_err(|e| format!("bad mcp rpc request: {e}"))?;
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
            McpRpcReq::Call { name, arguments } => self.handle_call(origin, name, arguments).await,
            McpRpcReq::ExecuteApproved { approval_id } => {
                self.handle_execute_approved(origin, &approval_id).await
            }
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
        let body_str = core::str::from_utf8(body).map_err(|_| "non-utf8 rpc body".to_string())?;
        let canon = canonicalize_json_str(body_str).map_err(|e| format!("strict json: {e}"))?;
        let req: ApprovalRpcReq =
            serde_json::from_str(&canon).map_err(|e| format!("bad approval req: {e}"))?;
        let now_s = match Self::now_s() {
            Ok(s) => s,
            Err(message) => {
                return serde_json::to_vec(&ApprovalRpcRes::Err { message })
                    .map_err(|e| e.to_string());
            }
        };
        let res = match req {
            ApprovalRpcReq::ListPending => ApprovalRpcRes::PendingList {
                items: self
                    .pending
                    .list_pending(now_s)
                    .into_iter()
                    .map(to_inspect)
                    .collect(),
            },
            ApprovalRpcReq::Inspect { approval_id } => {
                match self.pending.get(&approval_id, now_s) {
                    Some(p) => ApprovalRpcRes::Inspect {
                        item: to_inspect(p),
                    },
                    None => ApprovalRpcRes::Err {
                        message: "ApprovalNotFound".into(),
                    },
                }
            }
            ApprovalRpcReq::SubmitDecision {
                approval_id,
                decision,
            } => self.submit_decision(&approval_id, decision, now_s),
        };
        serde_json::to_vec(&res).map_err(|e| e.to_string())
    }

    fn submit_decision(
        &self,
        approval_id: &str,
        decision: ApprovalDecision,
        now_s: u64,
    ) -> ApprovalRpcRes {
        let Some(p) = self.pending.get(approval_id, now_s) else {
            return ApprovalRpcRes::Err {
                message: "ApprovalNotFound".into(),
            };
        };
        match decision {
            ApprovalDecision::Deny => match self.pending.set_denied(approval_id, now_s) {
                Ok(()) => ApprovalRpcRes::DecisionAccepted,
                Err(e) => ApprovalRpcRes::Err {
                    message: e.to_string(),
                },
            },
            ApprovalDecision::Approve { ticket_hex } => {
                let Ok(raw) = decode_hex(&ticket_hex) else {
                    return ApprovalRpcRes::Err {
                        message: "bad ticket_hex".into(),
                    };
                };
                let d = action_digest(
                    &p.peer_id(),
                    p.action_name(),
                    p.schema_hash(),
                    &p.meta().canon_args,
                    p.approval_id(),
                );
                let topic = action_topic(&d);
                match self
                    .verifier
                    .dry_run_verify(&raw, &p.peer_id(), &topic, now_s)
                {
                    Ok(approved) => match self.pending.set_approved(
                        approval_id,
                        raw,
                        approved.approver_id(),
                        now_s,
                    ) {
                        Ok(()) => ApprovalRpcRes::DecisionAccepted,
                        Err(e) => ApprovalRpcRes::Err {
                            message: e.to_string(),
                        },
                    },
                    Err(e) => ApprovalRpcRes::Err {
                        message: e.to_string(),
                    },
                }
            }
        }
    }

    async fn handle_call(&self, origin: NodeId, name: String, arguments: Value) -> McpRpcRes {
        let Some(handler) = self.registry.get(&name).cloned() else {
            return McpRpcRes::Err {
                message: format!("UnknownTool: {name}"),
            };
        };
        let raw_args = match serde_json::to_string(&arguments) {
            Ok(s) => s,
            Err(e) => {
                return McpRpcRes::Err {
                    message: format!("StrictJsonError: {e}"),
                };
            }
        };
        let canon_args = match canonicalize_json_str(&raw_args) {
            Ok(s) => s,
            Err(e) => {
                return McpRpcRes::Err {
                    message: format!("StrictJsonError: {e}"),
                };
            }
        };
        let def = handler.def().clone();
        if def.risk == ToolRisk::ReadOnly {
            if let Err(e) = handler.check_preconditions(&arguments).await {
                return McpRpcRes::Err {
                    message: format!("PreconditionFailed: {e}"),
                };
            }
            return match handler.execute(arguments).await {
                Ok(result) => McpRpcRes::Ok { result },
                Err(message) => McpRpcRes::Err { message },
            };
        }

        let now_s = match Self::now_s() {
            Ok(s) => s,
            Err(message) => return McpRpcRes::Err { message },
        };
        let approval_id = match PendingApprovalStore::<McpApprovalMeta>::new_approval_id() {
            Ok(id) => id,
            Err(e) => {
                return McpRpcRes::Err {
                    message: e.to_string(),
                };
            }
        };
        let expires_at = now_s.saturating_add(MAX_APPROVAL_TTL_S);
        let digest = action_digest(&origin, &name, &def.schema_hash, &canon_args, &approval_id);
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
        if let Err(e) = self.pending.insert(item, now_s) {
            return McpRpcRes::Err {
                message: e.to_string(),
            };
        }
        if let Some(ref cb) = self.on_pending {
            cb(&approval_id, &name);
        }
        McpRpcRes::PendingApproval { challenge }
    }

    async fn handle_execute_approved(&self, origin: NodeId, approval_id: &str) -> McpRpcRes {
        let now_s = match Self::now_s() {
            Ok(s) => s,
            Err(message) => return McpRpcRes::Err { message },
        };
        let lease = match self.pending.try_begin_execute(approval_id, &origin, now_s) {
            Ok(v) => v,
            Err(e) => {
                return McpRpcRes::Err {
                    message: e.to_string(),
                };
            }
        };
        let item = lease.approval().clone();
        let ticket_bytes = lease.ticket_bytes().to_vec();
        let approver_id = lease.approver_id();
        let mut exec_guard = ExecutingGuard {
            pending: &self.pending,
            approval_id: approval_id.to_string(),
            rollback: Some((ticket_bytes.clone(), approver_id)),
            burned: false,
            disarmed: false,
        };
        let Some(handler) = self.registry.get(item.action_name()).cloned() else {
            return McpRpcRes::Err {
                message: "UnknownTool".into(),
            };
        };
        if handler.def().schema_hash != *item.schema_hash() {
            return McpRpcRes::Err {
                message: "SchemaMismatch: tool schema changed after approval".into(),
            };
        }
        let d = action_digest(
            &item.peer_id(),
            item.action_name(),
            item.schema_hash(),
            &item.meta().canon_args,
            item.approval_id(),
        );
        let expected_topic = action_topic(&d);
        if let Err(e) =
            self.verifier
                .dry_run_verify(&ticket_bytes, &item.peer_id(), &expected_topic, now_s)
        {
            return McpRpcRes::Err {
                message: e.to_string(),
            };
        }
        if let Err(e) = handler.check_preconditions(&item.meta().args_value).await {
            return McpRpcRes::Err {
                message: format!("PreconditionFailed: {e}"),
            };
        }
        let burn_now = match Self::now_s() {
            Ok(s) => s,
            Err(message) => return McpRpcRes::Err { message },
        };
        if let Err(e) =
            self.verifier
                .verify_and_burn(&ticket_bytes, &item.peer_id(), &expected_topic, burn_now)
        {
            return McpRpcRes::Err {
                message: e.to_string(),
            };
        }
        exec_guard.burned = true;
        exec_guard.rollback = None;
        let res = match handler.execute(item.into_meta().args_value).await {
            Ok(result) => McpRpcRes::Ok { result },
            Err(message) => McpRpcRes::Err { message },
        };
        exec_guard.disarmed = true;
        self.pending.remove_completed(approval_id);
        res
    }
}

struct ExecutingGuard<'a> {
    pending: &'a PendingApprovalStore<McpApprovalMeta>,
    approval_id: String,
    rollback: Option<(Vec<u8>, NodeId)>,
    burned: bool,
    disarmed: bool,
}

impl Drop for ExecutingGuard<'_> {
    fn drop(&mut self) {
        if self.disarmed {
            return;
        }
        if self.burned {
            self.pending.remove_completed(&self.approval_id);
        } else if let Some((ticket_bytes, approver_pk)) = self.rollback.take() {
            self.pending
                .revert_to_approved(&self.approval_id, ticket_bytes, approver_pk);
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
