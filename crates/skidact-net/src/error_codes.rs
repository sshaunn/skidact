use iroh::endpoint::{ApplicationClose, ConnectionError, VarInt};
use skidact_core::auth::AuthErrorKind;

use crate::{DisconnectReason, NetError, NetErrorKind};

pub(crate) const CLOSE_OK: u32 = 0;
pub(crate) const BAD_REQUEST: u32 = 400;
pub(crate) const EXPIRED: u32 = 401;
pub(crate) const REVOKED: u32 = 403;
pub(crate) const TIMEOUT_OR_CANCEL: u32 = 408;
pub(crate) const REPLACED: u32 = 409;
pub(crate) const PAYLOAD_TOO_LARGE: u32 = 413;
pub(crate) const RATE_LIMITED: u32 = 429;
pub(crate) const CAPACITY_EXCEEDED: u32 = 503;

pub(crate) fn handshake_close_code(err: &NetError) -> (u32, &'static [u8]) {
    match err.kind() {
        NetErrorKind::Auth => match err.auth_category() {
            Some(AuthErrorKind::Expired | AuthErrorKind::NotYetValid) => (EXPIRED, b"expired"),
            Some(AuthErrorKind::RevokedOrReplayed) => (REVOKED, b"revoked"),
            _ => (REVOKED, b"unauthorized"),
        },
        NetErrorKind::UnauthorizedPeer | NetErrorKind::Rejected => (REVOKED, b"unauthorized"),
        NetErrorKind::CapacityExceeded => (CAPACITY_EXCEEDED, b"capacity"),
        NetErrorKind::Timeout => (TIMEOUT_OR_CANCEL, b"timeout"),
        NetErrorKind::Protocol | NetErrorKind::InvalidRelayUrl => (BAD_REQUEST, b"protocol"),
        NetErrorKind::Transport | NetErrorKind::Closed => (BAD_REQUEST, b"transport"),
    }
}

pub(crate) fn close_reason_from_code(code: VarInt) -> DisconnectReason {
    match u32::try_from(code.into_inner()).ok() {
        Some(EXPIRED) => DisconnectReason::Expired,
        Some(REVOKED) => DisconnectReason::Revoked,
        Some(REPLACED) => DisconnectReason::Replaced,
        _ => DisconnectReason::Closed,
    }
}

pub(crate) fn close_reason(err: &ConnectionError) -> DisconnectReason {
    match err {
        ConnectionError::ApplicationClosed(ApplicationClose { error_code, .. }) => {
            close_reason_from_code(*error_code)
        }
        _ => DisconnectReason::Closed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exhaustive_code_mapping() {
        assert_eq!(
            close_reason_from_code(VarInt::from_u32(EXPIRED)),
            DisconnectReason::Expired
        );
        assert_eq!(
            close_reason_from_code(VarInt::from_u32(REVOKED)),
            DisconnectReason::Revoked
        );
        assert_eq!(
            close_reason_from_code(VarInt::from_u32(REPLACED)),
            DisconnectReason::Replaced
        );
        assert_eq!(
            close_reason_from_code(VarInt::from_u32(CLOSE_OK)),
            DisconnectReason::Closed
        );
        assert_eq!(
            close_reason_from_code(VarInt::from_u32(CAPACITY_EXCEEDED)),
            DisconnectReason::Closed
        );
    }
}
