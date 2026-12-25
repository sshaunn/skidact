use iroh::endpoint::{ApplicationClose, ConnectionError, VarInt};

use crate::DisconnectReason;

pub(crate) const CLOSE_OK: u32 = 0;
pub(crate) const BAD_REQUEST: u32 = 400;
pub(crate) const EXPIRED: u32 = 401;
pub(crate) const REVOKED: u32 = 403;
pub(crate) const TIMEOUT_OR_CANCEL: u32 = 408;
pub(crate) const REPLACED: u32 = 409;
pub(crate) const PAYLOAD_TOO_LARGE: u32 = 413;
pub(crate) const RATE_LIMITED: u32 = 429;
pub(crate) const CAPACITY_EXCEEDED: u32 = 503;

pub(crate) fn close_reason_from_code(code: VarInt) -> DisconnectReason {
    if code == VarInt::from_u32(EXPIRED) {
        DisconnectReason::Expired
    } else if code == VarInt::from_u32(REVOKED) {
        DisconnectReason::Revoked
    } else if code == VarInt::from_u32(REPLACED) {
        DisconnectReason::Replaced
    } else {
        DisconnectReason::Closed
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
