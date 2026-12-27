use core::fmt;
use std::str::FromStr;
use std::sync::Arc;

use crate::error::OsError;

const MAX_WINDOW_ID_LEN: usize = 256;
const MAX_DISPLAY_ID_LEN: usize = 128;

fn validate_token_bounds(s: &str, max_len: usize, label: &str) -> Result<(), OsError> {
    if s.is_empty() || s.len() > max_len || s.bytes().any(|b| b.is_ascii_control()) {
        return Err(OsError::invalid_input(format!("invalid {label}")));
    }
    Ok(())
}

fn validate_window_token(s: &str) -> Result<(), OsError> {
    validate_token_bounds(s, MAX_WINDOW_ID_LEN, "WindowId")?;
    if let Some(rest) = s.strip_prefix("cg:") {
        let (pid, wid) = rest
            .split_once(':')
            .ok_or_else(|| OsError::invalid_input("invalid cg WindowId"))?;
        pid.parse::<i32>()
            .map_err(|_| OsError::invalid_input("invalid cg WindowId pid"))?;
        wid.parse::<u32>()
            .map_err(|_| OsError::invalid_input("invalid cg WindowId wid"))?;
        return Ok(());
    }
    if let Some(rest) = s.strip_prefix("x11:") {
        let (pid, xid) = rest
            .split_once(':')
            .ok_or_else(|| OsError::invalid_input("invalid x11 WindowId"))?;
        pid.parse::<i32>()
            .map_err(|_| OsError::invalid_input("invalid x11 WindowId pid"))?;
        xid.parse::<u32>()
            .map_err(|_| OsError::invalid_input("invalid x11 WindowId xid"))?;
        return Ok(());
    }
    if let Some(rest) = s.strip_prefix("atspi:") {
        let (bus, path_tail) = rest
            .split_once(":/")
            .ok_or_else(|| OsError::invalid_input("invalid atspi WindowId"))?;
        if bus.is_empty() || path_tail.is_empty() {
            return Err(OsError::invalid_input("invalid atspi WindowId"));
        }
        return Ok(());
    }
    if let Some(id) = s.strip_prefix("mock:")
        && !id.is_empty()
    {
        return Ok(());
    }
    Err(OsError::invalid_input("unknown WindowId token scheme"))
}

/// Opaque cross-platform window identifier (`!Copy`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WindowId(Arc<str>);

impl WindowId {
    #[cfg(any(target_os = "macos", target_os = "linux", feature = "test-util"))]
    pub(crate) fn from_token(token: String) -> Self {
        Self(Arc::from(token))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn parse_cg(&self) -> Option<(i32, u32)> {
        let rest = self.0.strip_prefix("cg:")?;
        let (pid, wid) = rest.split_once(':')?;
        Some((pid.parse().ok()?, wid.parse().ok()?))
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn parse_x11(&self) -> Option<(i32, u32)> {
        let rest = self.0.strip_prefix("x11:")?;
        let (pid, xid) = rest.split_once(':')?;
        Some((pid.parse().ok()?, xid.parse().ok()?))
    }

    #[cfg(any(all(target_os = "linux", feature = "ax"), test))]
    pub(crate) fn parse_atspi(&self) -> Option<(&str, &str)> {
        let rest = self.0.strip_prefix("atspi:")?;
        let idx = rest.find(":/")?;
        let bus = rest.get(..idx)?;
        let path = rest.get(idx + 1..)?;
        Some((bus, path))
    }
}

impl fmt::Display for WindowId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for WindowId {
    type Err = OsError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        validate_window_token(s)?;
        Ok(Self(Arc::from(s)))
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for WindowId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for WindowId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// Opaque platform-agnostic display identifier (`!Copy`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DisplayId(Arc<str>);

impl DisplayId {
    #[cfg(any(target_os = "macos", target_os = "linux", feature = "test-util"))]
    pub(crate) fn from_token(token: String) -> Self {
        Self(Arc::from(token))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn parse_cg(&self) -> Option<u32> {
        self.0.strip_prefix("cg:")?.parse().ok()
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn parse_x11(&self) -> Option<u32> {
        self.0.strip_prefix("x11:")?.parse().ok()
    }
}

impl fmt::Display for DisplayId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for DisplayId {
    type Err = OsError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        validate_token_bounds(s, MAX_DISPLAY_ID_LEN, "DisplayId")?;
        Ok(Self(Arc::from(s)))
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for DisplayId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for DisplayId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// Origin of a coordinate space.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum CoordOrigin {
    VirtualDesktop,
    Display(DisplayId),
    Window(WindowId),
}

/// Unit of measurement for coordinates in a [`CoordinateSpace`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum CoordUnit {
    LogicalPoints,
    PhysicalPixels,
}

/// Coordinate space pairing an origin and unit (`!Copy`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct CoordinateSpace {
    origin: CoordOrigin,
    unit: CoordUnit,
}

impl CoordinateSpace {
    #[must_use]
    pub const fn virtual_logical() -> Self {
        Self {
            origin: CoordOrigin::VirtualDesktop,
            unit: CoordUnit::LogicalPoints,
        }
    }

    #[must_use]
    pub const fn virtual_physical() -> Self {
        Self {
            origin: CoordOrigin::VirtualDesktop,
            unit: CoordUnit::PhysicalPixels,
        }
    }

    #[must_use]
    pub const fn display(id: DisplayId, unit: CoordUnit) -> Self {
        Self {
            origin: CoordOrigin::Display(id),
            unit,
        }
    }

    #[must_use]
    pub const fn window(id: WindowId, unit: CoordUnit) -> Self {
        Self {
            origin: CoordOrigin::Window(id),
            unit,
        }
    }

    #[must_use]
    pub const fn origin(&self) -> &CoordOrigin {
        &self.origin
    }

    #[must_use]
    pub const fn unit(&self) -> CoordUnit {
        self.unit
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_id_from_str_parses_and_rejects_invalid() {
        for valid in [
            "cg:123:456",
            "cg:-1:0",
            "x11:0:789",
            "atspi::1.42:/org/a11y/atspi/accessible/1",
            "mock:win-1",
        ] {
            let wid: WindowId = valid.parse().expect("valid WindowId");
            assert_eq!(wid.as_str(), valid);
            assert_eq!(wid.to_string(), valid);
        }
        let atspi: WindowId = "atspi::1.42:/org/a11y/root".parse().unwrap();
        assert_eq!(atspi.parse_atspi(), Some((":1.42", "/org/a11y/root")));

        for invalid in [
            "",
            "cg:abc:1",
            "cg:1",
            "x11:1:bad",
            "atspi::/no_bus",
            "atspi:bus:no_slash",
            "mock:",
            "unknown:1",
            "mock:a\nb",
            &format!("mock:{}", "x".repeat(300)),
        ] {
            assert!(
                invalid.parse::<WindowId>().is_err(),
                "should fail: {invalid}"
            );
        }
    }
}
