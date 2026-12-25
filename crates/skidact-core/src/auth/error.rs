use core::fmt;
use std::error::Error;

/// Coarse classification of authentication, ticket, and key-storage errors.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthErrorKind {
    BadFormat,
    UnsupportedVersion,
    InvalidPattern,
    TooManyPatterns,
    NonCanonicalOrder,
    BadSignature,
    WrongIssuer,
    WrongSubject,
    Expired,
    NotYetValid,
    TtlExceeded,
    RevokedOrReplayed,
    RevocationFull,
    PolicyDenied,
    InsecurePermissions,
    ClockAnomaly,
    RngFailed,
    Io,
}

/// Opaque authentication, ticket, and key-storage error (`!Clone`, `!PartialEq`).
pub struct AuthError {
    kind: AuthErrorKind,
    unsupported_version: Option<u8>,
    detail: Option<String>,
    source: Option<Box<dyn Error + Send + Sync>>,
}

impl AuthError {
    pub(crate) fn new(kind: AuthErrorKind) -> Self {
        Self {
            kind,
            unsupported_version: None,
            detail: None,
            source: None,
        }
    }

    pub(crate) fn unsupported_version_err(ver: u8) -> Self {
        Self {
            kind: AuthErrorKind::UnsupportedVersion,
            unsupported_version: Some(ver),
            detail: Some(format!("unsupported version {ver}")),
            source: None,
        }
    }

    pub(crate) fn io(err: std::io::Error) -> Self {
        Self {
            kind: AuthErrorKind::Io,
            unsupported_version: None,
            detail: Some(err.to_string()),
            source: Some(Box::new(err)),
        }
    }

    /// Returns the coarse error category.
    #[must_use]
    pub fn kind(&self) -> AuthErrorKind {
        self.kind
    }

    /// Returns the unsupported version number if `kind() == AuthErrorKind::UnsupportedVersion`.
    #[must_use]
    pub fn unsupported_version(&self) -> Option<u8> {
        self.unsupported_version
    }

    /// Returns `true` if this error represents an expired credential.
    #[must_use]
    pub fn is_expired(&self) -> bool {
        self.kind == AuthErrorKind::Expired
    }

    /// Returns `true` if this error represents a revoked or replayed credential.
    #[must_use]
    pub fn is_revoked(&self) -> bool {
        self.kind == AuthErrorKind::RevokedOrReplayed
    }
}

impl fmt::Debug for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut ds = f.debug_struct("AuthError");
        ds.field("kind", &self.kind);
        if let Some(v) = self.unsupported_version {
            ds.field("unsupported_version", &v);
        }
        if let Some(ref d) = self.detail {
            ds.field("detail", d);
        }
        ds.finish()
    }
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (&self.detail, self.unsupported_version) {
            (Some(d), _) => write!(f, "{:?}: {d}", self.kind),
            (None, Some(v)) => write!(f, "{:?}({v})", self.kind),
            (None, None) => write!(f, "{:?}", self.kind),
        }
    }
}

impl Error for AuthError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.source.as_deref().map(|e| e as &(dyn Error + 'static))
    }
}

impl From<std::io::Error> for AuthError {
    fn from(e: std::io::Error) -> Self {
        Self::io(e)
    }
}
