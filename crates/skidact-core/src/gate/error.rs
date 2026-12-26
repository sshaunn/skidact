use core::fmt;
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

    /// Returns the coarse error category.
    #[must_use]
    pub fn kind(&self) -> GateErrorKind {
        self.kind
    }
}

impl fmt::Debug for GateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        crate::error_fmt::fmt_debug_error(f, "GateError", &self.kind, self.detail.as_deref())
    }
}

impl fmt::Display for GateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        crate::error_fmt::fmt_kind_detail(f, &self.kind, self.detail.as_deref())
    }
}

impl Error for GateError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.source.as_deref().map(|e| e as &(dyn Error + 'static))
    }
}
