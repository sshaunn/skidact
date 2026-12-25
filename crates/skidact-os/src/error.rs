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

#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum OsError {
    NotTrusted,
    PermissionDenied(PermissionKind),
    WindowNotFound,
    StaleHandle,
    UnsupportedPlatform,
    InvalidInput(String),
    WatchdogTriggered,
    Timeout,
    ActionFailed(String),
}

impl fmt::Display for OsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotTrusted => write!(f, "accessibility trust permission not granted"),
            Self::PermissionDenied(kind) => write!(f, "permission denied: {kind}"),
            Self::WindowNotFound => write!(f, "target window not found"),
            Self::StaleHandle => write!(f, "stale or unknown element handle"),
            Self::UnsupportedPlatform => write!(f, "unsupported platform"),
            Self::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
            Self::WatchdogTriggered => write!(f, "input watchdog triggered"),
            Self::Timeout => write!(f, "os operation timed out"),
            Self::ActionFailed(msg) => write!(f, "os action failed: {msg}"),
        }
    }
}

impl std::error::Error for OsError {}
