use core::fmt;

#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum PermissionKind {
    Accessibility,
    ScreenCapture,
    InputPost,
    InputListen,
}

impl fmt::Display for PermissionKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Accessibility => write!(f, "Accessibility"),
            Self::ScreenCapture => write!(f, "ScreenCapture"),
            Self::InputPost => write!(f, "InputPost"),
            Self::InputListen => write!(f, "InputListen"),
        }
    }
}

/// Categorized kind of an [`OsError`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum OsErrorKind {
    NotTrusted,
    PermissionDenied(PermissionKind),
    WindowNotFound,
    StaleHandle,
    UnsupportedPlatform,
    InvalidInput,
    WatchdogTriggered,
    Timeout,
    ActionFailed,
}

impl fmt::Display for OsErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotTrusted => write!(f, "accessibility trust permission not granted"),
            Self::PermissionDenied(kind) => write!(f, "permission denied: {kind}"),
            Self::WindowNotFound => write!(f, "target window not found"),
            Self::StaleHandle => write!(f, "stale or unknown element handle"),
            Self::UnsupportedPlatform => write!(f, "unsupported platform"),
            Self::InvalidInput => write!(f, "invalid input"),
            Self::WatchdogTriggered => write!(f, "input watchdog triggered"),
            Self::Timeout => write!(f, "os operation timed out"),
            Self::ActionFailed => write!(f, "os action failed"),
        }
    }
}

/// Opaque error returned by OS automation backends.
pub struct OsError {
    kind: OsErrorKind,
    message: Option<String>,
    source: Option<Box<dyn std::error::Error + Send + Sync>>,
}

macro_rules! const_err_ctors {
    ($($name:ident => $kind:expr),+ $(,)?) => {
        $(
            #[must_use]
            pub const fn $name() -> Self {
                Self::new($kind)
            }
        )+
    };
}

impl OsError {
    /// Creates an error with the given [`OsErrorKind`].
    #[must_use]
    pub const fn new(kind: OsErrorKind) -> Self {
        Self {
            kind,
            message: None,
            source: None,
        }
    }

    /// Creates an error with a kind and contextual message.
    #[must_use]
    pub fn with_message(kind: OsErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: Some(message.into()),
            source: None,
        }
    }

    /// Creates an error with a kind, contextual message, and underlying cause.
    #[must_use]
    pub fn with_source(
        kind: OsErrorKind,
        message: impl Into<String>,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self {
            kind,
            message: Some(message.into()),
            source: Some(Box::new(source)),
        }
    }

    /// Returns the error category.
    #[must_use]
    pub const fn kind(&self) -> OsErrorKind {
        self.kind
    }

    const_err_ctors! {
        not_trusted => OsErrorKind::NotTrusted,
        window_not_found => OsErrorKind::WindowNotFound,
        stale_handle => OsErrorKind::StaleHandle,
        unsupported_platform => OsErrorKind::UnsupportedPlatform,
        watchdog_triggered => OsErrorKind::WatchdogTriggered,
        timeout => OsErrorKind::Timeout,
    }

    #[must_use]
    pub const fn permission_denied(kind: PermissionKind) -> Self {
        Self::new(OsErrorKind::PermissionDenied(kind))
    }

    #[must_use]
    pub fn invalid_input(msg: impl Into<String>) -> Self {
        Self::with_message(OsErrorKind::InvalidInput, msg)
    }

    #[must_use]
    pub fn action_failed(msg: impl Into<String>) -> Self {
        Self::with_message(OsErrorKind::ActionFailed, msg)
    }
}

impl fmt::Debug for OsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OsError")
            .field("kind", &self.kind)
            .field("message", &self.message)
            .field("has_source", &self.source.is_some())
            .finish()
    }
}

impl fmt::Display for OsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.message {
            Some(msg) if !msg.is_empty() => write!(f, "{}: {msg}", self.kind),
            _ => fmt::Display::fmt(&self.kind, f),
        }
    }
}

impl std::error::Error for OsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_deref()
            .map(|e| e as &(dyn std::error::Error + 'static))
    }
}

#[cfg(all(
    target_os = "linux",
    any(
        feature = "doctor",
        feature = "ax",
        feature = "foreground-input",
        feature = "capture",
        feature = "clipboard"
    )
))]
macro_rules! impl_x11_from {
    ($($ty:ty => $label:expr),+ $(,)?) => {
        $(
            impl From<$ty> for OsError {
                fn from(err: $ty) -> Self {
                    Self::action_failed(format!("{}: {err}", $label))
                }
            }
        )+
    };
}

#[cfg(all(
    target_os = "linux",
    any(
        feature = "doctor",
        feature = "ax",
        feature = "foreground-input",
        feature = "capture",
        feature = "clipboard"
    )
))]
impl_x11_from!(
    x11rb::errors::ReplyError => "x11 reply error",
    x11rb::errors::ConnectionError => "x11 connection error",
);
