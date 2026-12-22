use std::sync::Arc;

use serde_json::Value;
use skidact_auth::{encode_hex, random_ticket_id, NodeId};

use crate::approval::ApprovalKind;
use crate::host::McpHost;
use crate::jcs::{action_digest, action_topic, canonicalize_jcs, lease_digest, lease_topic};
use crate::lease::CapabilityLease;
use crate::protocol::McpBackend;
use crate::receipt::ReceiptInput;
use crate::registry::{ToolContext, ToolHandler};
use crate::wire::{McpRpcReq, McpRpcRes};
use crate::BoxFuture;

impl McpHost {
    pub(crate) async fn handle_execute_approved(
        &self,
        origin: NodeId,
        approval_id: &str,
    ) -> McpRpcRes {
        let now_s = Self::now_s();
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

        let burn_now = Self::now_s();
        if let ApprovalKind::LeaseGrant {
            lease_exp_unix_s, ..
        } = kind
        {
            if let Err(e) = self.leases.can_mint(lease_exp_unix_s, burn_now) {
                self.pending
                    .revert_to_approved(approval_id, ticket_bytes, approver_pk, kind);
                return McpRpcRes::Err { message: e };
            }
        }

        let (_pk, vt) = match self.verifier.verify_and_burn(
            &ticket_bytes,
            &item.peer_id,
            &expected_topic,
            burn_now,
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
                if let Err(e) = self.leases.mint_and_consume_first(lease, burn_now) {
                    self.pending.remove_completed(approval_id);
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
                burn_now,
                minted_lease_id,
            )
            .await;
        self.pending.remove_completed(approval_id);
        res
    }

    #[allow(clippy::too_many_arguments, reason = "internal execution helper")]
    pub(crate) async fn check_and_run(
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
            lease_id,
        )
        .await
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "internal execution and receipt helper"
    )]
    pub(crate) async fn run_with_ctx(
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
        let out = match handler.execute(&mut ctx, args).await {
            Ok(v) => v,
            Err(message) => return McpRpcRes::Err { message },
        };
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
