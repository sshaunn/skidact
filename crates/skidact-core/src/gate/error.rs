use std::error::Error;

use crate::auth::AuthError;

/// Coarse classification of two-phase approval gate errors.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GateErrorKind {
    LockPoisoned,
    StoreFull,
    NotFound,
    Expired,
    NotPending,
    PeerMismatch,
    StillPending,
    AlreadyExecuting,
    AlreadyExists,
    Denied,
    InvalidTicket,
    AuthDenied,
    RngFailed,
}

/// Opaque approval gate error (`!Clone`, `!PartialEq`) with optional `Error::source()`.
pub struct GateError {
    kind: GateErrorKind,
    detail: Option<String>,
    source: Option<Box<dyn Error + Send + Sync>>,
}

impl GateError {
    pub(crate) fn new(kind: GateErrorKind) -> Self {
        Self {
            kind,
            detail: None,
            source: None,
        }
    }

    pub(crate) fn with_detail(kind: GateErrorKind, detail: String) -> Self {
        Self {
            kind,
            detail: Some(detail),
            source: None,
        }
    }

    pub(crate) fn with_auth_source(kind: GateErrorKind, err: AuthError) -> Self {
        Self {
            kind,
            detail: Some(err.to_string()),
            source: Some(Box::new(err)),
        }
    }
}

crate::error_fmt::impl_core_error!(GateError, GateErrorKind, source);
