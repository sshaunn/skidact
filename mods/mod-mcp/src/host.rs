use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;
use skidact_auth::{encode_hex, NodeId};
use skidact_wire::parse_origin_tlv;

use crate::approval::{
    ApprovalStatus, ApprovalVerifier, PendingApproval, PendingApprovalStore, MAX_APPROVAL_TTL_S,
};
use crate::approval_rpc::handle_approval_rpc;
pub use crate::host_exec::LocalMcpBackend;
use crate::jcs::{
    action_digest, action_topic, canonicalize_jcs, lease_digest, lease_topic, parse_strict_jcs_json,
};
use crate::lease::CapabilityLeaseWal;
use crate::receipt::ExecutionReceiptLog;
use crate::registry::{ToolContext, ToolRegistry, ToolRisk};
pub use crate::wire::*;

pub trait ApprovalNotifier: Send + Sync + 'static {
    fn notify(&self, challenge: &ApprovalChallenge);
}

#[derive(Debug, Clone)]
pub struct McpHostConfig {
    pub approval_ttl_s: u64,
}

impl Default for McpHostConfig {
    fn default() -> Self {
        Self {
            approval_ttl_s: MAX_APPROVAL_TTL_S,
        }
    }
}

pub struct McpHost {
    pub(crate) cfg: McpHostConfig,
    pub(crate) registry: ToolRegistry,
    pub(crate) verifier: Arc<ApprovalVerifier>,
    pub(crate) pending: PendingApprovalStore,
    pub(crate) leases: Arc<CapabilityLeaseWal>,
    pub(crate) receipts: Arc<ExecutionReceiptLog>,
    pub(crate) notifier: Option<Arc<dyn ApprovalNotifier>>,
}

impl McpHost {
    pub fn new(
        cfg: McpHostConfig,
        registry: ToolRegistry,
        verifier: Arc<ApprovalVerifier>,
        leases: Arc<CapabilityLeaseWal>,
        receipts: Arc<ExecutionReceiptLog>,
        notifier: Option<Arc<dyn ApprovalNotifier>>,
    ) -> Self {
        Self {
            cfg,
            registry,
            verifier,
            pending: PendingApprovalStore::default(),
            leases,
            receipts,
            notifier,
        }
    }

    pub(crate) fn now_s() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }

    fn resolve_origin(ext: &[u8]) -> Result<NodeId, String> {
        let ext_len = u16::try_from(ext.len()).map_err(|_| "ext too large".to_string())?;
        let (origin, _) = parse_origin_tlv(ext_len, ext).map_err(|e| format!("{e:?}"))?;
        origin.map(NodeId).ok_or_else(|| "MissingOrigin".into())
    }

    pub async fn handle_mcp_rpc_frame(&self, ext: &[u8], body: &[u8]) -> Result<Vec<u8>, String> {
        let origin = Self::resolve_origin(ext)?;
        let body_str = core::str::from_utf8(body).map_err(|_| "non-utf8 rpc body".to_string())?;
        let val = parse_strict_jcs_json(body_str).map_err(|e| format!("strict json: {e}"))?;
        let req: McpRpcReq =
            serde_json::from_value(val).map_err(|e| format!("bad mcp rpc request: {e}"))?;
        let res = self.dispatch_mcp(origin, req).await;
        serde_json::to_vec(&res).map_err(|e| e.to_string())
    }

    pub async fn handle_approval_rpc_frame(
        &self,
        ext: &[u8],
        body: &[u8],
    ) -> Result<Vec<u8>, String> {
        let origin = Self::resolve_origin(ext)?;
        if !self.verifier.is_approver(&origin.0) {
            let res = ApprovalRpcRes::Err {
                message: "AuthDenied: origin is not a registered approver_pk".into(),
            };
            return serde_json::to_vec(&res).map_err(|e| e.to_string());
        }
        let body_str = core::str::from_utf8(body).map_err(|_| "non-utf8 rpc body".to_string())?;
        let val = parse_strict_jcs_json(body_str).map_err(|e| format!("strict json: {e}"))?;
        let req: ApprovalRpcReq =
            serde_json::from_value(val).map_err(|e| format!("bad approval req: {e}"))?;
        let res = handle_approval_rpc(&self.pending, &self.verifier, req, Self::now_s());
        serde_json::to_vec(&res).map_err(|e| e.to_string())
    }

    pub(crate) async fn dispatch_mcp(&self, origin: NodeId, req: McpRpcReq) -> McpRpcRes {
        match req {
            McpRpcReq::ListTools => McpRpcRes::Tools {
                tools: self
                    .registry
                    .defs()
                    .map(|d| ToolDefWire {
                        name: d.name.clone(),
                        description: d.description.clone(),
                        input_schema: d.input_schema.clone(),
                        risk: d.risk,
                        schema_hash_hex: encode_hex(&d.schema_hash),
                    })
                    .collect(),
            },
            McpRpcReq::Call {
                name,
                arguments,
                lease_id,
                requested_lease_uses,
            } => {
                self.handle_call(origin, name, arguments, lease_id, requested_lease_uses)
                    .await
            }
            McpRpcReq::ExecuteApproved { approval_id } => {
                self.handle_execute_approved(origin, &approval_id).await
            }
            McpRpcReq::PollApproval { approval_id } => match self.pending.get(&approval_id) {
                None => McpRpcRes::Err {
                    message: "ApprovalNotFound".into(),
                },
                Some(p) => {
                    if p.peer_id != origin {
                        return McpRpcRes::Err {
                            message: "AuthDenied: approval peer mismatch".into(),
                        };
                    }
                    let now_s = Self::now_s();
                    let state = match p.status {
                        ApprovalStatus::Pending if now_s >= p.expires_at_unix_s => {
                            ApprovalPollState::Expired
                        }
                        ApprovalStatus::Pending => ApprovalPollState::Pending,
                        ApprovalStatus::Approved { .. } if now_s >= p.expires_at_unix_s => {
                            ApprovalPollState::Expired
                        }
                        ApprovalStatus::Approved { .. } => ApprovalPollState::Approved,
                        ApprovalStatus::Executing => ApprovalPollState::Executing,
                        ApprovalStatus::Denied => ApprovalPollState::Denied,
                        ApprovalStatus::Expired => ApprovalPollState::Expired,
                    };
                    McpRpcRes::Poll { state }
                }
            },
        }
    }

    async fn handle_call(
        &self,
        origin: NodeId,
        name: String,
        arguments: Value,
        lease_id: Option<String>,
        requested_lease_uses: Option<u32>,
    ) -> McpRpcRes {
        let Some(handler) = self.registry.get(&name).cloned() else {
            return McpRpcRes::Err {
                message: format!("UnknownTool: {name}"),
            };
        };
        let jcs_args = match canonicalize_jcs(&arguments) {
            Ok(s) => s,
            Err(e) => {
                return McpRpcRes::Err {
                    message: format!("JcsError: {e}"),
                }
            }
        };
        let def = handler.def().clone();
        let now_s = Self::now_s();

        if def.risk == ToolRisk::ReadOnly {
            let ctx = ToolContext {
                origin,
                approval_id: None,
                pre_state_hash: None,
                post_state_hash: None,
            };
            return self
                .check_and_run(&handler, ctx, None, None, arguments, &jcs_args, now_s, None)
                .await;
        }

        if let Some(lid) = lease_id {
            if let Err(e) =
                self.leases
                    .check_eligible(&lid, &origin, &name, &def.schema_hash, now_s)
            {
                return McpRpcRes::Err { message: e };
            }
            let mut ctx = ToolContext {
                origin,
                approval_id: Some(lid.clone()),
                pre_state_hash: None,
                post_state_hash: None,
            };
            if let Err(e) = handler.check_preconditions(&mut ctx, &arguments).await {
                return McpRpcRes::Err {
                    message: format!("PreconditionFailed: {e}"),
                };
            }
            let consume_now = Self::now_s();
            if let Err(e) = self
                .leases
                .consume(&lid, &origin, &name, &def.schema_hash, consume_now)
            {
                return McpRpcRes::Err { message: e };
            }
            return self
                .run_with_ctx(
                    &handler,
                    ctx,
                    None,
                    None,
                    arguments,
                    &jcs_args,
                    consume_now,
                    Some(lid),
                )
                .await;
        }

        let approval_id = PendingApprovalStore::new_approval_id();
        let ttl = self.cfg.approval_ttl_s.clamp(1, MAX_APPROVAL_TTL_S);
        let expires_at = now_s.saturating_add(ttl);
        let digest = action_digest(&origin, &name, &def.schema_hash, &jcs_args, &approval_id);
        let act_topic = action_topic(&digest);
        let l_topic = requested_lease_uses.map(|uses| {
            let ld = lease_digest(
                &origin,
                &def.schema_hash,
                uses,
                expires_at,
                &approval_id,
                &[format!("tool.{name}")],
            );
            lease_topic(&ld)
        });
        let challenge = ApprovalChallenge {
            approval_id: approval_id.clone(),
            tool_name: name.clone(),
            action_digest_hex: encode_hex(&digest),
            action_topic: act_topic,
            lease_topic: l_topic,
            expires_at_unix_s: expires_at,
        };
        let item = PendingApproval {
            approval_id,
            peer_id: origin,
            tool_name: name,
            schema_hash: def.schema_hash,
            input_schema_jcs: def.input_schema_jcs,
            jcs_args,
            args_value: arguments,
            expires_at_unix_s: expires_at,
            requested_lease_uses,
            status: ApprovalStatus::Pending,
        };
        if let Err(message) = self.pending.insert(item, now_s) {
            return McpRpcRes::Err { message };
        }
        if let Some(ref n) = self.notifier {
            n.notify(&challenge);
        }
        McpRpcRes::PendingApproval { challenge }
    }
}
