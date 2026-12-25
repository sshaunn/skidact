use core::fmt;

use skidact_core::auth::{AuthError, AuthErrorKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum TransportMode {
    #[default]
    DirectAndRelay,
    RelayOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum CongestionControl {
    #[default]
    Default,
    Bbr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DisconnectReason {
    Closed,
    Expired,
    Revoked,
    Replaced,
}

/// Coarse category for [`NetError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NetErrorKind {
    Auth,
    InvalidRelayUrl,
    UnauthorizedPeer,
    Rejected,
    Timeout,
    CapacityExceeded,
    Protocol,
    Transport,
    Closed,
}

/// Opaque transport/handshake error returned by `skidact-net`.
#[derive(Debug)]
pub struct NetError {
    kind: NetErrorKind,
    auth_kind: Option<AuthErrorKind>,
    detail: Option<String>,
    source: Option<AuthError>,
}

impl NetError {
    pub(crate) fn new(kind: NetErrorKind) -> Self {
        Self {
            kind,
            auth_kind: None,
            detail: None,
            source: None,
        }
    }

    pub(crate) fn with_detail(kind: NetErrorKind, detail: impl Into<String>) -> Self {
        Self {
            kind,
            auth_kind: None,
            detail: Some(detail.into()),
            source: None,
        }
    }

    pub(crate) fn auth(err: AuthError) -> Self {
        Self {
            kind: NetErrorKind::Auth,
            auth_kind: Some(err.kind()),
            detail: Some(err.to_string()),
            source: Some(err),
        }
    }

    pub(crate) fn auth_kind(kind: AuthErrorKind) -> Self {
        Self {
            kind: NetErrorKind::Auth,
            auth_kind: Some(kind),
            detail: Some(format!("{kind:?}")),
            source: None,
        }
    }

    pub(crate) fn invalid_relay_url() -> Self {
        Self::new(NetErrorKind::InvalidRelayUrl)
    }

    pub(crate) fn unauthorized_peer() -> Self {
        Self::new(NetErrorKind::UnauthorizedPeer)
    }

    pub(crate) fn rejected(msg: impl Into<String>) -> Self {
        Self::with_detail(NetErrorKind::Rejected, msg)
    }

    pub(crate) fn timeout() -> Self {
        Self::new(NetErrorKind::Timeout)
    }

    pub(crate) fn capacity_exceeded() -> Self {
        Self::new(NetErrorKind::CapacityExceeded)
    }

    pub(crate) fn protocol(msg: impl Into<String>) -> Self {
        Self::with_detail(NetErrorKind::Protocol, msg)
    }

    pub(crate) fn transport(msg: impl Into<String>) -> Self {
        Self::with_detail(NetErrorKind::Transport, msg)
    }

    pub(crate) fn closed() -> Self {
        Self::new(NetErrorKind::Closed)
    }

    pub(crate) fn clone_shallow(&self) -> Self {
        Self {
            kind: self.kind,
            auth_kind: self.auth_kind,
            detail: self.detail.clone(),
            source: None,
        }
    }

    /// Returns the coarse error category.
    #[must_use]
    pub fn kind(&self) -> NetErrorKind {
        self.kind
    }

    /// Returns the underlying `AuthErrorKind` when `kind() == NetErrorKind::Auth`.
    #[must_use]
    pub fn auth_category(&self) -> Option<AuthErrorKind> {
        self.auth_kind
    }

    /// Returns `true` for transient transport or timeout failures that may succeed on retry.
    #[must_use]
    pub fn is_retryable(&self) -> bool {
        matches!(self.kind, NetErrorKind::Timeout | NetErrorKind::Transport)
    }

    /// Returns `true` when the error originated from `skidact-core` authentication/authorization.
    #[must_use]
    pub fn is_auth(&self) -> bool {
        matches!(
            self.kind,
            NetErrorKind::Auth | NetErrorKind::UnauthorizedPeer
        )
    }

    /// Returns optional diagnostic detail.
    #[must_use]
    pub fn detail(&self) -> Option<&str> {
        self.detail.as_deref()
    }
}

impl fmt::Display for NetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.detail {
            Some(msg) => write!(f, "{:?}: {msg}", self.kind),
            None => write!(f, "{:?}", self.kind),
        }
    }
}

impl std::error::Error for NetError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_ref()
            .map(|e| e as &(dyn std::error::Error + 'static))
    }
}

impl From<AuthError> for NetError {
    fn from(e: AuthError) -> Self {
        Self::auth(e)
    }
}

/// Coarse category for [`RpcCallError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RpcCallErrorKind {
    NotSent,
    OutcomeUnknown,
    Rejected,
    AuthRejected,
    ProtocolError,
}

/// Explicit RPC failure semantics: never auto-retry when [`RpcCallError::is_outcome_unknown`] is true!
#[derive(Debug)]
pub struct RpcCallError {
    kind: RpcCallErrorKind,
    auth_kind: Option<AuthErrorKind>,
    detail: Option<String>,
}

impl RpcCallError {
    pub(crate) fn not_sent(msg: impl Into<String>) -> Self {
        Self {
            kind: RpcCallErrorKind::NotSent,
            auth_kind: None,
            detail: Some(msg.into()),
        }
    }

    pub(crate) fn outcome_unknown(msg: impl Into<String>) -> Self {
        Self {
            kind: RpcCallErrorKind::OutcomeUnknown,
            auth_kind: None,
            detail: Some(msg.into()),
        }
    }

    pub(crate) fn rejected(msg: impl Into<String>) -> Self {
        Self {
            kind: RpcCallErrorKind::Rejected,
            auth_kind: None,
            detail: Some(msg.into()),
        }
    }

    pub(crate) fn auth_rejected_kind(kind: AuthErrorKind) -> Self {
        Self {
            kind: RpcCallErrorKind::AuthRejected,
            auth_kind: Some(kind),
            detail: Some(format!("{kind:?}")),
        }
    }

    pub(crate) fn protocol_error(msg: impl Into<String>) -> Self {
        Self {
            kind: RpcCallErrorKind::ProtocolError,
            auth_kind: None,
            detail: Some(msg.into()),
        }
    }

    #[must_use]
    pub fn kind(&self) -> RpcCallErrorKind {
        self.kind
    }

    #[must_use]
    pub fn auth_category(&self) -> Option<AuthErrorKind> {
        self.auth_kind
    }

    #[must_use]
    pub fn is_outcome_unknown(&self) -> bool {
        self.kind == RpcCallErrorKind::OutcomeUnknown
    }

    #[must_use]
    pub fn is_not_sent(&self) -> bool {
        self.kind == RpcCallErrorKind::NotSent
    }

    #[must_use]
    pub fn detail(&self) -> Option<&str> {
        self.detail.as_deref()
    }
}

impl fmt::Display for RpcCallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.detail {
            Some(msg) => write!(f, "{:?}: {msg}", self.kind),
            None => write!(f, "{:?}", self.kind),
        }
    }
}

impl std::error::Error for RpcCallError {}

/// Coarse category for [`UniSendError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum UniSendErrorKind {
    NotSent,
    QueueFull,
    PayloadTooLarge,
    UnauthorizedTopic,
    Timeout,
    Closed,
    Transport,
}

/// Error returned by unidirectional stream and datagram send operations.
#[derive(Debug)]
pub struct UniSendError {
    kind: UniSendErrorKind,
    detail: Option<String>,
}

impl UniSendError {
    pub(crate) fn not_sent(msg: impl Into<String>) -> Self {
        Self {
            kind: UniSendErrorKind::NotSent,
            detail: Some(msg.into()),
        }
    }

    pub(crate) fn queue_full() -> Self {
        Self {
            kind: UniSendErrorKind::QueueFull,
            detail: None,
        }
    }

    pub(crate) fn payload_too_large() -> Self {
        Self {
            kind: UniSendErrorKind::PayloadTooLarge,
            detail: None,
        }
    }

    pub(crate) fn timeout() -> Self {
        Self {
            kind: UniSendErrorKind::Timeout,
            detail: None,
        }
    }

    pub(crate) fn closed() -> Self {
        Self {
            kind: UniSendErrorKind::Closed,
            detail: None,
        }
    }

    pub(crate) fn transport(msg: impl Into<String>) -> Self {
        Self {
            kind: UniSendErrorKind::Transport,
            detail: Some(msg.into()),
        }
    }

    #[must_use]
    pub fn kind(&self) -> UniSendErrorKind {
        self.kind
    }

    #[must_use]
    pub fn detail(&self) -> Option<&str> {
        self.detail.as_deref()
    }
}

impl fmt::Display for UniSendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.detail {
            Some(msg) => write!(f, "{:?}: {msg}", self.kind),
            None => write!(f, "{:?}", self.kind),
        }
    }
}

impl std::error::Error for UniSendError {}
