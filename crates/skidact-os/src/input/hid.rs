use crate::input::types::KeyCode;

const HID_MAP: &[(KeyCode, u16)] = &[
    (KeyCode::A, 0x04),
    (KeyCode::B, 0x05),
    (KeyCode::C, 0x06),
    (KeyCode::D, 0x07),
    (KeyCode::E, 0x08),
    (KeyCode::F, 0x09),
    (KeyCode::G, 0x0A),
    (KeyCode::H, 0x0B),
    (KeyCode::I, 0x0C),
    (KeyCode::J, 0x0D),
    (KeyCode::K, 0x0E),
    (KeyCode::L, 0x0F),
    (KeyCode::M, 0x10),
    (KeyCode::N, 0x11),
    (KeyCode::O, 0x12),
    (KeyCode::P, 0x13),
    (KeyCode::Q, 0x14),
    (KeyCode::R, 0x15),
    (KeyCode::S, 0x16),
    (KeyCode::T, 0x17),
    (KeyCode::U, 0x18),
    (KeyCode::V, 0x19),
    (KeyCode::W, 0x1A),
    (KeyCode::X, 0x1B),
    (KeyCode::Y, 0x1C),
    (KeyCode::Z, 0x1D),
    (KeyCode::Num1, 0x1E),
    (KeyCode::Num2, 0x1F),
    (KeyCode::Num3, 0x20),
    (KeyCode::Num4, 0x21),
    (KeyCode::Num5, 0x22),
    (KeyCode::Num6, 0x23),
    (KeyCode::Num7, 0x24),
    (KeyCode::Num8, 0x25),
    (KeyCode::Num9, 0x26),
    (KeyCode::Num0, 0x27),
    (KeyCode::Return, 0x28),
    (KeyCode::Escape, 0x29),
    (KeyCode::Backspace, 0x2A),
    (KeyCode::Tab, 0x2B),
    (KeyCode::Space, 0x2C),
    (KeyCode::Minus, 0x2D),
    (KeyCode::Equal, 0x2E),
    (KeyCode::LeftBracket, 0x2F),
    (KeyCode::RightBracket, 0x30),
    (KeyCode::Backslash, 0x31),
    (KeyCode::Semicolon, 0x33),
    (KeyCode::Quote, 0x34),
    (KeyCode::Grave, 0x35),
    (KeyCode::Comma, 0x36),
    (KeyCode::Period, 0x37),
    (KeyCode::Slash, 0x38),
    (KeyCode::CapsLock, 0x39),
    (KeyCode::F1, 0x3A),
    (KeyCode::F2, 0x3B),
    (KeyCode::F3, 0x3C),
    (KeyCode::F4, 0x3D),
    (KeyCode::F5, 0x3E),
    (KeyCode::F6, 0x3F),
    (KeyCode::F7, 0x40),
    (KeyCode::F8, 0x41),
    (KeyCode::F9, 0x42),
    (KeyCode::F10, 0x43),
    (KeyCode::F11, 0x44),
    (KeyCode::F12, 0x45),
    (KeyCode::Home, 0x4A),
    (KeyCode::PageUp, 0x4B),
    (KeyCode::ForwardDelete, 0x4C),
    (KeyCode::End, 0x4D),
    (KeyCode::PageDown, 0x4E),
    (KeyCode::Right, 0x4F),
    (KeyCode::Left, 0x50),
    (KeyCode::Down, 0x51),
    (KeyCode::Up, 0x52),
    (KeyCode::Control, 0xE0),
    (KeyCode::Shift, 0xE1),
    (KeyCode::Alt, 0xE2),
    (KeyCode::Meta, 0xE3),
    (KeyCode::RightControl, 0xE4),
    (KeyCode::RightShift, 0xE5),
    (KeyCode::RightAlt, 0xE6),
    (KeyCode::RightMeta, 0xE7),
];

impl KeyCode {
    /// Returns the USB HID Keyboard/Keypad Usage Page (`0x07`) code when a standard mapping exists.
    #[must_use]
    pub fn to_hid_usage(&self) -> Option<u16> {
        HID_MAP
            .iter()
            .find_map(|&(key, usage)| (key == *self).then_some(usage))
    }

    /// Converts a USB HID Usage Page (`0x07`) code into a [`KeyCode`].
    #[must_use]
    pub fn from_hid_usage(usage: u16) -> Self {
        HID_MAP
            .iter()
            .find_map(|&(key, code)| (code == usage).then_some(key))
            .unwrap_or(Self::Raw(usage))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hid_usage_roundtrip() {
        for key in [
            KeyCode::A,
            KeyCode::Z,
            KeyCode::Num0,
            KeyCode::Return,
            KeyCode::Escape,
            KeyCode::F12,
            KeyCode::Left,
            KeyCode::Meta,
            KeyCode::RightAlt,
        ] {
            let usage = key.to_hid_usage().unwrap();
            assert_eq!(KeyCode::from_hid_usage(usage), key);
        }
        assert!(KeyCode::Raw(0xFE).to_hid_usage().is_none());
        assert_eq!(KeyCode::from_hid_usage(0x999), KeyCode::Raw(0x999));
        assert_eq!(
            crate::input::canonicalize_key(KeyCode::Raw(0x04)),
            KeyCode::A
        );
        assert_eq!(
            crate::input::canonicalize_key(KeyCode::Raw(0x2C)),
            KeyCode::Space
        );
        assert_eq!(
            crate::input::canonicalize_key(KeyCode::Raw(0x00)),
            KeyCode::Raw(0x00)
        );
    }
}
