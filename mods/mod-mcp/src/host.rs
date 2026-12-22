use core::fmt;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use skidact_auth::{decode_hex, encode_hex, random_ticket_id, NodeId};
use skidact_wire::parse_origin_tlv;

use crate::approval::{
    ApprovalKind, ApprovalStatus, ApprovalVerifier, PendingApproval, PendingApprovalStore,
    MAX_APPROVAL_TTL_S,
};
use crate::jcs::{
    action_digest, action_topic, canonicalize_jcs, lease_digest, lease_topic, parse_strict_jcs_json,
};
use crate::lease::{CapabilityLease, CapabilityLeaseWal};
use crate::protocol::McpBackend;
use crate::receipt::{ExecutionReceiptLog, ReceiptInput};
use crate::registry::{ToolContext, ToolHandler, ToolMiddleware, ToolRegistry, ToolRisk};
use crate::BoxFuture;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpError {
    InvalidJson(String),
    MissingOrigin,
    UnknownTool(String),
    SchemaMismatch,
    PreconditionFailed(String),
    AuthDenied(String),
    Approval(String),
    ToolFailed(String),
}

impl fmt::Display for McpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolDefWire {
    pub name: String,
    pub description: String,
    #[serde(rename = "inputSchema")]
    pub input_schema: Value,
    pub risk: ToolRisk,
    pub schema_hash_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalChallenge {
    pub approval_id: String,
    pub tool_name: String,
    pub action_digest_hex: String,
    pub action_topic: String,
    pub lease_topic: Option<String>,
    pub expires_at_unix_s: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalInspect {
    pub approval_id: String,
    pub peer_id_hex: String,
    pub tool_name: String,
    pub schema_hash_hex: String,
    pub input_schema_jcs: String,
    pub jcs_args: String,
    pub expires_at_unix_s: u64,
    pub requested_lease_uses: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ApprovalDecision {
    ApproveAction {
        ticket_hex: String,
    },
    ApproveLease {
        ticket_hex: String,
        max_uses: u32,
        lease_exp_unix_s: u64,
    },
    Deny,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ApprovalPollState {
    Pending,
    Approved,
    Executing,
    Denied,
    Cancelled,
    Expired,
    Completed {
        result: Value,
        lease_id: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum McpRpcReq {
    ListTools,
    Call {
        name: String,
        #[serde(default)]
        arguments: Value,
        #[serde(default)]
        lease_id: Option<String>,
        #[serde(default)]
        requested_lease_uses: Option<u32>,
    },
    ExecuteApproved {
        approval_id: String,
        #[serde(default)]
        ticket_hex: Option<String>,
    },
    CancelApproval {
        approval_id: String,
    },
    PollApproval {
        approval_id: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum McpRpcRes {
    Tools {
        tools: Vec<ToolDefWire>,
    },
    Ok {
        result: Value,
        lease_id: Option<String>,
    },
    PendingApproval {
        challenge: ApprovalChallenge,
    },
    Poll {
        state: ApprovalPollState,
    },
    Cancelled,
    Err {
        message: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ApprovalRpcReq {
    ListPending,
    Inspect {
        approval_id: String,
    },
    SubmitDecision {
        approval_id: String,
        decision: ApprovalDecision,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ApprovalRpcRes {
    PendingList { items: Vec<ApprovalInspect> },
    Inspect { item: ApprovalInspect },
    DecisionAccepted,
    Err { message: String },
}

pub trait ApprovalNotifier: Send + Sync + 'static {
    fn notify(&self, challenge: &ApprovalChallenge);
}

#[derive(Debug, Clone, Copy)]
pub enum OriginMode {
    RequireRemoteTlv,
    AllowLocal(NodeId),
}

#[derive(Debug, Clone)]
pub struct McpHostConfig {
    pub approval_ttl_s: u64,
    pub origin_mode: OriginMode,
}

impl Default for McpHostConfig {
    fn default() -> Self {
        Self {
            approval_ttl_s: MAX_APPROVAL_TTL_S,
            origin_mode: OriginMode::RequireRemoteTlv,
        }
    }
}

pub struct McpHost {
    cfg: McpHostConfig,
    registry: ToolRegistry,
    verifier: Arc<ApprovalVerifier>,
    pending: PendingApprovalStore,
    leases: Arc<CapabilityLeaseWal>,
    receipts: Arc<ExecutionReceiptLog>,
    middlewares: Vec<Arc<dyn ToolMiddleware>>,
    notifier: Option<Arc<dyn ApprovalNotifier>>,
}

impl McpHost {
    #[allow(
        clippy::too_many_arguments,
        reason = "explicit dependency injection for L1 host"
    )]
    pub fn new(
        cfg: McpHostConfig,
        registry: ToolRegistry,
        verifier: Arc<ApprovalVerifier>,
        leases: Arc<CapabilityLeaseWal>,
        receipts: Arc<ExecutionReceiptLog>,
        middlewares: Vec<Arc<dyn ToolMiddleware>>,
        notifier: Option<Arc<dyn ApprovalNotifier>>,
    ) -> Self {
        Self {
            cfg,
            registry,
            verifier,
            pending: PendingApprovalStore::default(),
            leases,
            receipts,
            middlewares,
            notifier,
        }
    }

    fn now_s() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }

    fn resolve_origin(&self, ext: &[u8]) -> Result<NodeId, String> {
        let ext_len = u16::try_from(ext.len()).map_err(|_| "ext too large".to_string())?;
        let (origin, _) = parse_origin_tlv(ext_len, ext).map_err(|e| format!("{e:?}"))?;
        match (origin, self.cfg.origin_mode) {
            (Some(pk), _) => Ok(NodeId(pk)),
            (None, OriginMode::AllowLocal(local)) => Ok(local),
            (None, OriginMode::RequireRemoteTlv) => Err("MissingOrigin".into()),
        }
    }

    pub async fn handle_mcp_rpc_frame(&self, ext: &[u8], body: &[u8]) -> Result<Vec<u8>, String> {
        let origin = self.resolve_origin(ext)?;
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
        let origin = self.resolve_origin(ext)?;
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
        let res = self.dispatch_approval(req);
        serde_json::to_vec(&res).map_err(|e| e.to_string())
    }

    async fn dispatch_mcp(&self, origin: NodeId, req: McpRpcReq) -> McpRpcRes {
        match req {
            McpRpcReq::ListTools => McpRpcRes::Tools {
                tools: self
                    .registry
                    .defs()
                    .into_iter()
                    .map(|d| ToolDefWire {
                        name: d.name,
                        description: d.description,
                        input_schema: d.input_schema,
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
            McpRpcReq::ExecuteApproved {
                approval_id,
                ticket_hex,
            } => {
                self.handle_execute_approved(origin, &approval_id, ticket_hex)
                    .await
            }
            McpRpcReq::CancelApproval { approval_id } => {
                match self.pending.set_cancelled(&approval_id) {
                    Ok(()) => McpRpcRes::Cancelled,
                    Err(message) => McpRpcRes::Err { message },
                }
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
                    let state = match p.status {
                        ApprovalStatus::Pending => ApprovalPollState::Pending,
                        ApprovalStatus::Approved { .. } => ApprovalPollState::Approved,
                        ApprovalStatus::Executing => ApprovalPollState::Executing,
                        ApprovalStatus::Denied => ApprovalPollState::Denied,
                        ApprovalStatus::Cancelled => ApprovalPollState::Cancelled,
                        ApprovalStatus::Expired => ApprovalPollState::Expired,
                        ApprovalStatus::Completed { result, lease_id } => {
                            ApprovalPollState::Completed { result, lease_id }
                        }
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
            return self
                .run_and_record(
                    &handler, origin, None, None, None, arguments, &jcs_args, now_s,
                )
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
            if let Err(e) = self
                .leases
                .consume(&lid, &origin, &name, &def.schema_hash, now_s)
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
                    now_s,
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

    async fn handle_execute_approved(
        &self,
        origin: NodeId,
        approval_id: &str,
        ticket_hex_override: Option<String>,
    ) -> McpRpcRes {
        let now_s = Self::now_s();
        if let Some(ref hex_tok) = ticket_hex_override {
            let Some(p) = self.pending.get(approval_id) else {
                return McpRpcRes::Err {
                    message: "ApprovalNotFound".into(),
                };
            };
            if p.peer_id != origin {
                return McpRpcRes::Err {
                    message: "AuthDenied: peer mismatch".into(),
                };
            }
            if matches!(p.status, ApprovalStatus::Pending) {
                let Ok(raw_tik) = decode_hex(hex_tok) else {
                    return McpRpcRes::Err {
                        message: "bad ticket hex".into(),
                    };
                };
                let digest = action_digest(
                    &p.peer_id,
                    &p.tool_name,
                    &p.schema_hash,
                    &p.jcs_args,
                    &p.approval_id,
                );
                let topic = action_topic(&digest);
                match self
                    .verifier
                    .dry_run_verify(&raw_tik, &p.peer_id, &topic, now_s)
                {
                    Ok((pk, _)) => {
                        let _ = self.pending.set_approved(
                            approval_id,
                            raw_tik,
                            pk,
                            ApprovalKind::OneTimeAction,
                            now_s,
                        );
                    }
                    Err(message) => return McpRpcRes::Err { message },
                }
            }
        }

        let (item, ticket_bytes, approver_pk, kind) =
            match self.pending.try_begin_execute(approval_id, &origin, now_s) {
                Ok(v) => v,
                Err(message) => return McpRpcRes::Err { message },
            };
        let Some(handler) = self.registry.get(&item.tool_name).cloned() else {
            self.pending
                .revert_to_approved(approval_id, ticket_bytes, approver_pk, kind);
            return McpRpcRes::Err {
                message: "UnknownTool".into(),
            };
        };
        if handler.def().schema_hash != item.schema_hash {
            self.pending
                .revert_to_approved(approval_id, ticket_bytes, approver_pk, kind);
            return McpRpcRes::Err {
                message: "SchemaMismatch: tool schema changed after approval".into(),
            };
        }

        let expected_topic = match kind {
            ApprovalKind::OneTimeAction => {
                let d = action_digest(
                    &item.peer_id,
                    &item.tool_name,
                    &item.schema_hash,
                    &item.jcs_args,
                    &item.approval_id,
                );
                action_topic(&d)
            }
            ApprovalKind::LeaseGrant {
                max_uses,
                lease_exp_unix_s,
            } => {
                let d = lease_digest(
                    &item.peer_id,
                    &item.schema_hash,
                    max_uses,
                    lease_exp_unix_s,
                    &item.approval_id,
                    &[format!("tool.{}", item.tool_name)],
                );
                lease_topic(&d)
            }
        };

        if let Err(e) =
            self.verifier
                .dry_run_verify(&ticket_bytes, &item.peer_id, &expected_topic, now_s)
        {
            self.pending
                .revert_to_approved(approval_id, ticket_bytes, approver_pk, kind);
            return McpRpcRes::Err { message: e };
        }

        let mut ctx = ToolContext {
            origin,
            approval_id: Some(approval_id.to_string()),
            pre_state_hash: None,
            post_state_hash: None,
        };
        if let Err(e) = handler
            .check_preconditions(&mut ctx, &item.args_value)
            .await
        {
            self.pending
                .revert_to_approved(approval_id, ticket_bytes, approver_pk, kind);
            return McpRpcRes::Err {
                message: format!("PreconditionFailed: {e}"),
            };
        }

        let (_pk, vt) = match self.verifier.verify_and_burn(
            &ticket_bytes,
            &item.peer_id,
            &expected_topic,
            now_s,
        ) {
            Ok(v) => v,
            Err(e) => {
                self.pending
                    .revert_to_approved(approval_id, ticket_bytes, approver_pk, kind);
                return McpRpcRes::Err { message: e };
            }
        };

        let minted_lease_id = match kind {
            ApprovalKind::OneTimeAction => None,
            ApprovalKind::LeaseGrant {
                max_uses,
                lease_exp_unix_s,
            } => {
                let lid = format!("lease_{}", encode_hex(&random_ticket_id()));
                let lease = CapabilityLease {
                    lease_id: lid.clone(),
                    peer_id: item.peer_id.0,
                    exact_topics: vec![format!("tool.{}", item.tool_name)],
                    schema_hash: item.schema_hash,
                    remaining_uses: max_uses,
                    expires_at_unix_s: lease_exp_unix_s,
                };
                if let Err(e) = self.leases.mint(lease, now_s) {
                    return McpRpcRes::Err { message: e };
                }
                if let Err(e) = self.leases.consume(
                    &lid,
                    &item.peer_id,
                    &item.tool_name,
                    &item.schema_hash,
                    now_s,
                ) {
                    return McpRpcRes::Err { message: e };
                }
                Some(lid)
            }
        };

        let res = self
            .run_with_ctx(
                &handler,
                ctx,
                Some(approver_pk),
                Some(vt.ticket_id()),
                item.args_value,
                &item.jcs_args,
                now_s,
                minted_lease_id.clone(),
            )
            .await;
        if let McpRpcRes::Ok {
            ref result,
            ref lease_id,
        } = res
        {
            self.pending
                .finish_completed(approval_id, result.clone(), lease_id.clone());
        }
        res
    }

    #[allow(clippy::too_many_arguments, reason = "internal execution helper")]
    async fn run_and_record(
        &self,
        handler: &Arc<dyn ToolHandler>,
        origin: NodeId,
        approval_id: Option<String>,
        approver_pk: Option<[u8; 32]>,
        ticket_id: Option<[u8; 16]>,
        args: Value,
        jcs_args: &str,
        now_s: u64,
    ) -> McpRpcRes {
        let mut ctx = ToolContext {
            origin,
            approval_id,
            pre_state_hash: None,
            post_state_hash: None,
        };
        if let Err(e) = handler.check_preconditions(&mut ctx, &args).await {
            return McpRpcRes::Err {
                message: format!("PreconditionFailed: {e}"),
            };
        }
        self.run_with_ctx(
            handler,
            ctx,
            approver_pk,
            ticket_id,
            args,
            jcs_args,
            now_s,
            None,
        )
        .await
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "internal execution and receipt helper"
    )]
    async fn run_with_ctx(
        &self,
        handler: &Arc<dyn ToolHandler>,
        mut ctx: ToolContext,
        approver_pk: Option<[u8; 32]>,
        ticket_id: Option<[u8; 16]>,
        args: Value,
        jcs_args: &str,
        now_s: u64,
        lease_id: Option<String>,
    ) -> McpRpcRes {
        let def = handler.def();
        for mw in &self.middlewares {
            if let Err(e) = mw.before_execute(&ctx, &def.name, &args) {
                return McpRpcRes::Err { message: e };
            }
        }
        let mut out = match handler.execute(&mut ctx, args).await {
            Ok(v) => v,
            Err(message) => return McpRpcRes::Err { message },
        };
        for mw in &self.middlewares {
            mw.after_execute(&ctx, &def.name, &mut out);
        }
        let out_jcs = canonicalize_jcs(&out).unwrap_or_else(|_| out.to_string());
        let receipt_in = ReceiptInput {
            ts_unix_s: now_s,
            origin_node_id: ctx.origin.0,
            tool_name: def.name.clone(),
            schema_hash: def.schema_hash,
            args_hash: *blake3::hash(jcs_args.as_bytes()).as_bytes(),
            approver_pk,
            ticket_id,
            pre_state_hash: ctx.pre_state_hash,
            post_state_hash: ctx.post_state_hash,
            result_hash: *blake3::hash(out_jcs.as_bytes()).as_bytes(),
        };
        if let Err(e) = self.receipts.append(receipt_in) {
            return McpRpcRes::Err {
                message: format!("receipt log failed: {e}"),
            };
        }
        McpRpcRes::Ok {
            result: out,
            lease_id,
        }
    }

    fn dispatch_approval(&self, req: ApprovalRpcReq) -> ApprovalRpcRes {
        let now_s = Self::now_s();
        match req {
            ApprovalRpcReq::ListPending => {
                let items = self
                    .pending
                    .list_pending(now_s)
                    .into_iter()
                    .map(to_inspect)
                    .collect();
                ApprovalRpcRes::PendingList { items }
            }
            ApprovalRpcReq::Inspect { approval_id } => match self.pending.get(&approval_id) {
                Some(p) => ApprovalRpcRes::Inspect {
                    item: to_inspect(p),
                },
                None => ApprovalRpcRes::Err {
                    message: "ApprovalNotFound".into(),
                },
            },
            ApprovalRpcReq::SubmitDecision {
                approval_id,
                decision,
            } => {
                let Some(p) = self.pending.get(&approval_id) else {
                    return ApprovalRpcRes::Err {
                        message: "ApprovalNotFound".into(),
                    };
                };
                match decision {
                    ApprovalDecision::Deny => match self.pending.set_denied(&approval_id) {
                        Ok(()) => ApprovalRpcRes::DecisionAccepted,
                        Err(message) => ApprovalRpcRes::Err { message },
                    },
                    ApprovalDecision::ApproveAction { ticket_hex } => {
                        let Ok(raw) = decode_hex(&ticket_hex) else {
                            return ApprovalRpcRes::Err {
                                message: "bad ticket_hex".into(),
                            };
                        };
                        let d = action_digest(
                            &p.peer_id,
                            &p.tool_name,
                            &p.schema_hash,
                            &p.jcs_args,
                            &p.approval_id,
                        );
                        let topic = action_topic(&d);
                        match self
                            .verifier
                            .dry_run_verify(&raw, &p.peer_id, &topic, now_s)
                        {
                            Ok((pk, _)) => match self.pending.set_approved(
                                &approval_id,
                                raw,
                                pk,
                                ApprovalKind::OneTimeAction,
                                now_s,
                            ) {
                                Ok(()) => ApprovalRpcRes::DecisionAccepted,
                                Err(message) => ApprovalRpcRes::Err { message },
                            },
                            Err(message) => ApprovalRpcRes::Err { message },
                        }
                    }
                    ApprovalDecision::ApproveLease {
                        ticket_hex,
                        max_uses,
                        lease_exp_unix_s,
                    } => {
                        let Ok(raw) = decode_hex(&ticket_hex) else {
                            return ApprovalRpcRes::Err {
                                message: "bad ticket_hex".into(),
                            };
                        };
                        let d = lease_digest(
                            &p.peer_id,
                            &p.schema_hash,
                            max_uses,
                            lease_exp_unix_s,
                            &p.approval_id,
                            &[format!("tool.{}", p.tool_name)],
                        );
                        let topic = lease_topic(&d);
                        match self
                            .verifier
                            .dry_run_verify(&raw, &p.peer_id, &topic, now_s)
                        {
                            Ok((pk, _)) => match self.pending.set_approved(
                                &approval_id,
                                raw,
                                pk,
                                ApprovalKind::LeaseGrant {
                                    max_uses,
                                    lease_exp_unix_s,
                                },
                                now_s,
                            ) {
                                Ok(()) => ApprovalRpcRes::DecisionAccepted,
                                Err(message) => ApprovalRpcRes::Err { message },
                            },
                            Err(message) => ApprovalRpcRes::Err { message },
                        }
                    }
                }
            }
        }
    }
}

fn to_inspect(p: PendingApproval) -> ApprovalInspect {
    ApprovalInspect {
        approval_id: p.approval_id,
        peer_id_hex: p.peer_id.to_hex(),
        tool_name: p.tool_name,
        schema_hash_hex: encode_hex(&p.schema_hash),
        input_schema_jcs: p.input_schema_jcs,
        jcs_args: p.jcs_args,
        expires_at_unix_s: p.expires_at_unix_s,
        requested_lease_uses: p.requested_lease_uses,
    }
}

/// In-process `McpBackend` wrapping an `Arc<McpHost>` directly (zero bus/RPC hops).
pub struct LocalMcpBackend {
    host: Arc<McpHost>,
    local_id: NodeId,
}

impl LocalMcpBackend {
    pub fn new(host: Arc<McpHost>, local_id: NodeId) -> Self {
        Self { host, local_id }
    }

    async fn call_local(&self, req: McpRpcReq) -> Result<McpRpcRes, String> {
        Ok(self.host.dispatch_mcp(self.local_id, req).await)
    }
}

impl McpBackend for LocalMcpBackend {
    fn roundtrip(&self, req: McpRpcReq) -> BoxFuture<'_, Result<McpRpcRes, String>> {
        Box::pin(self.call_local(req))
    }
}
