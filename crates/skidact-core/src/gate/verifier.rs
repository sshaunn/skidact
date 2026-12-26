use std::sync::Arc;

use crate::auth::{
    MAX_CLOCK_SKEW_S, NodeId, RevocationSet, UnverifiedTicket, VerifiedTicket, VerifyOptions,
};
use crate::gate::{GateError, GateErrorKind};

/// Opaque verified approval result returned by `ApprovalVerifier`.
#[derive(Debug, Clone)]
pub struct VerifiedApproval {
    approver_id: NodeId,
    ticket: VerifiedTicket,
}

impl VerifiedApproval {
    /// Returns the verified approver `NodeId`.
    #[must_use]
    pub fn approver_id(&self) -> NodeId {
        self.approver_id
    }

    /// Returns the verified `VerifiedTicket`.
    #[must_use]
    pub fn ticket(&self) -> &VerifiedTicket {
        &self.ticket
    }
}

/// Multi-approver `SKTK` verifier with single-pass non-burning dry-run and real WAL burn.
#[derive(Debug)]
pub struct ApprovalVerifier {
    approver_ids: Vec<NodeId>,
    revocations: Arc<RevocationSet>,
}

impl ApprovalVerifier {
    #[must_use]
    pub fn new(approver_ids: Vec<NodeId>, revocations: Arc<RevocationSet>) -> Self {
        Self {
            approver_ids,
            revocations,
        }
    }

    #[must_use]
    pub fn is_approver(&self, id: &NodeId) -> bool {
        self.approver_ids.contains(id)
    }

    fn verify_inner(
        &self,
        ticket_bytes: &[u8],
        subject: &NodeId,
        exact_topic: &str,
        now_unix_s: u64,
        burn: bool,
    ) -> Result<VerifiedApproval, GateError> {
        let uv = UnverifiedTicket::decode(ticket_bytes)
            .map_err(|e| GateError::with_auth_source(GateErrorKind::InvalidTicket, e))?;
        let approver_id = uv.issuer_id();
        if !self.approver_ids.contains(&approver_id) {
            return Err(GateError::with_detail(
                GateErrorKind::AuthDenied,
                "no matching approver_id verified ticket".into(),
            ));
        }
        let vt = uv
            .verify(
                &approver_id,
                subject,
                now_unix_s,
                &self.revocations,
                VerifyOptions::new().require_one_time(true),
            )
            .map_err(|e| GateError::with_auth_source(GateErrorKind::AuthDenied, e))?;
        if !vt.can_pub(exact_topic) {
            return Err(GateError::with_detail(
                GateErrorKind::AuthDenied,
                format!("missing exact topic {exact_topic}"),
            ));
        }
        if burn {
            self.revocations
                .record_burn(
                    vt.ticket_id(),
                    vt.expires_at_unix_s(),
                    now_unix_s,
                    MAX_CLOCK_SKEW_S,
                )
                .map_err(|e| GateError::with_auth_source(GateErrorKind::AuthDenied, e))?;
        }
        Ok(VerifiedApproval {
            approver_id,
            ticket: vt,
        })
    }

    /// Validates an `SKTK` against any configured `approver_id` WITHOUT burning it in the WAL.
    pub fn dry_run_verify(
        &self,
        ticket_bytes: &[u8],
        subject: &NodeId,
        exact_topic: &str,
        now_unix_s: u64,
    ) -> Result<VerifiedApproval, GateError> {
        self.verify_inner(ticket_bytes, subject, exact_topic, now_unix_s, false)
    }

    /// Burns `FLAG_ONE_TIME` in the real `RevocationSet` WAL (`fsync`-before-execute).
    pub fn verify_and_burn(
        &self,
        ticket_bytes: &[u8],
        subject: &NodeId,
        exact_topic: &str,
        now_unix_s: u64,
    ) -> Result<VerifiedApproval, GateError> {
        self.verify_inner(ticket_bytes, subject, exact_topic, now_unix_s, true)
    }
}
