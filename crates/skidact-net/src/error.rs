use core::fmt;

use skidact_core::auth::{AuthError, AuthErrorKind};

fn fmt_error<K: fmt::Debug>(
    kind: K,
    detail: Option<&str>,
    f: &mut fmt::Formatter<'_>,
) -> fmt::Result {
    match detail {
        Some(msg) => write!(f, "{kind:?}: {msg}"),
        None => write!(f, "{kind:?}"),
    }
}

macro_rules! impl_net_error {
    ($name:ident, $kind:ident, $ctor_vis:vis, auth) => {
        impl_net_error!($name, $kind, $ctor_vis);
        impl $name {
            /// Returns the underlying `AuthErrorKind` when this error carries an auth category.
            #[must_use]
            pub fn auth_category(&self) -> Option<AuthErrorKind> {
                self.auth_kind
            }
        }
    };
    ($name:ident, $kind:ident, $ctor_vis:vis) => {
        impl $name {
            /// Returns the coarse error category.
            #[must_use]
            pub fn kind(&self) -> $kind {
                self.kind
            }

            /// Returns optional diagnostic detail.
            #[must_use]
            pub fn detail(&self) -> Option<&str> {
                self.detail.as_deref()
            }

            $ctor_vis fn with_detail(kind: $kind, detail: impl Into<String>) -> Self {
                let mut e = Self::new(kind);
                e.detail = Some(detail.into());
                e
            }

            $ctor_vis fn with_source(
                kind: $kind,
                detail: impl Into<String>,
                source: impl std::error::Error + Send + Sync + 'static,
            ) -> Self {
                let mut e = Self::new(kind);
                e.detail = Some(detail.into());
                e.source = Some(Box::new(source));
                e
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt_error(self.kind, self.detail.as_deref(), f)
            }
        }

        impl std::error::Error for $name {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                self.source
                    .as_deref()
                    .map(|e| e as &(dyn std::error::Error + 'static))
            }
        }
    };
}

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
    source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
}

impl NetError {
    #[must_use]
    pub fn new(kind: NetErrorKind) -> Self {
        Self {
            kind,
            auth_kind: None,
            detail: None,
            source: None,
        }
    }

    pub(crate) fn proto(msg: impl Into<String>) -> Self {
        Self::with_detail(NetErrorKind::Protocol, msg)
    }

    pub(crate) fn transport(err: impl fmt::Display) -> Self {
        Self::with_detail(NetErrorKind::Transport, err.to_string())
    }

    pub(crate) fn auth(err: AuthError) -> Self {
        Self {
            kind: NetErrorKind::Auth,
            auth_kind: Some(err.kind()),
            detail: Some(err.to_string()),
            source: Some(Box::new(err)),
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

    pub(crate) fn clone_shallow(&self) -> Self {
        Self {
            kind: self.kind,
            auth_kind: self.auth_kind,
            detail: self.detail.clone(),
            source: None,
        }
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
}

impl_net_error!(NetError, NetErrorKind, pub, auth);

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
    source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
}

impl RpcCallError {
    pub(crate) fn new(kind: RpcCallErrorKind) -> Self {
        Self {
            kind,
            auth_kind: None,
            detail: None,
            source: None,
        }
    }

    pub(crate) fn auth_rejected_kind(kind: AuthErrorKind) -> Self {
        Self {
            kind: RpcCallErrorKind::AuthRejected,
            auth_kind: Some(kind),
            detail: Some(format!("{kind:?}")),
            source: None,
        }
    }

    #[must_use]
    pub fn is_outcome_unknown(&self) -> bool {
        self.kind == RpcCallErrorKind::OutcomeUnknown
    }

    #[must_use]
    pub fn is_not_sent(&self) -> bool {
        self.kind == RpcCallErrorKind::NotSent
    }
}

impl_net_error!(RpcCallError, RpcCallErrorKind, pub(crate), auth);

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
    source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
}

impl UniSendError {
    pub(crate) fn new(kind: UniSendErrorKind) -> Self {
        Self {
            kind,
            detail: None,
            source: None,
        }
    }
}

impl_net_error!(UniSendError, UniSendErrorKind, pub(crate));
