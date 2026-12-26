use crate::input::{KeyCode, MouseButton};

pub(crate) fn keycode_to_keysym(key: KeyCode) -> Option<u32> {
    let sym = match key {
        KeyCode::A => 0x0061,
        KeyCode::B => 0x0062,
        KeyCode::C => 0x0063,
        KeyCode::D => 0x0064,
        KeyCode::E => 0x0065,
        KeyCode::F => 0x0066,
        KeyCode::G => 0x0067,
        KeyCode::H => 0x0068,
        KeyCode::I => 0x0069,
        KeyCode::J => 0x006a,
        KeyCode::K => 0x006b,
        KeyCode::L => 0x006c,
        KeyCode::M => 0x006d,
        KeyCode::N => 0x006e,
        KeyCode::O => 0x006f,
        KeyCode::P => 0x0070,
        KeyCode::Q => 0x0071,
        KeyCode::R => 0x0072,
        KeyCode::S => 0x0073,
        KeyCode::T => 0x0074,
        KeyCode::U => 0x0075,
        KeyCode::V => 0x0076,
        KeyCode::W => 0x0077,
        KeyCode::X => 0x0078,
        KeyCode::Y => 0x0079,
        KeyCode::Z => 0x007a,
        KeyCode::Num0 => 0x0030,
        KeyCode::Num1 => 0x0031,
        KeyCode::Num2 => 0x0032,
        KeyCode::Num3 => 0x0033,
        KeyCode::Num4 => 0x0034,
        KeyCode::Num5 => 0x0035,
        KeyCode::Num6 => 0x0036,
        KeyCode::Num7 => 0x0037,
        KeyCode::Num8 => 0x0038,
        KeyCode::Num9 => 0x0039,
        KeyCode::Return => 0xff0d,
        KeyCode::Tab => 0xff09,
        KeyCode::Space => 0x0020,
        KeyCode::Escape => 0xff1b,
        KeyCode::Backspace => 0xff08,
        KeyCode::Left => 0xff51,
        KeyCode::Right => 0xff53,
        KeyCode::Up => 0xff52,
        KeyCode::Down => 0xff54,
        KeyCode::Shift => 0xffe1,
        KeyCode::RightShift => 0xffe2,
        KeyCode::Control => 0xffe3,
        KeyCode::RightControl => 0xffe4,
        KeyCode::Alt => 0xffe9,
        KeyCode::RightAlt => 0xffea,
        KeyCode::Meta => 0xffeb,
        KeyCode::RightMeta => 0xffec,
        KeyCode::CapsLock => 0xffe5,
        KeyCode::ForwardDelete => 0xffff,
        KeyCode::Home => 0xff50,
        KeyCode::End => 0xff57,
        KeyCode::PageUp => 0xff55,
        KeyCode::PageDown => 0xff56,
        KeyCode::F1 => 0xffbe,
        KeyCode::F2 => 0xffbf,
        KeyCode::F3 => 0xffc0,
        KeyCode::F4 => 0xffc1,
        KeyCode::F5 => 0xffc2,
        KeyCode::F6 => 0xffc3,
        KeyCode::F7 => 0xffc4,
        KeyCode::F8 => 0xffc5,
        KeyCode::F9 => 0xffc6,
        KeyCode::F10 => 0xffc7,
        KeyCode::F11 => 0xffc8,
        KeyCode::F12 => 0xffc9,
        KeyCode::Minus => 0x002d,
        KeyCode::Equal => 0x003d,
        KeyCode::LeftBracket => 0x005b,
        KeyCode::RightBracket => 0x005d,
        KeyCode::Backslash => 0x005c,
        KeyCode::Semicolon => 0x003b,
        KeyCode::Quote => 0x0027,
        KeyCode::Comma => 0x002c,
        KeyCode::Period => 0x002e,
        KeyCode::Slash => 0x002f,
        KeyCode::Grave => 0x0060,
        KeyCode::Raw(_) => return None,
    };
    Some(sym)
}

pub(crate) fn char_to_keysym(ch: char) -> Option<u32> {
    match ch {
        '\n' | '\r' => Some(0xff0d),
        '\t' => Some(0xff09),
        c if (' '..='~').contains(&c) => Some(u32::from(c)),
        c => {
            let code = u32::from(c);
            if code >= 0x00a0 {
                Some(0x0100_0000 | code)
            } else {
                None
            }
        }
    }
}

pub(crate) fn mouse_button_number(button: MouseButton) -> Option<u8> {
    match button {
        MouseButton::Left => Some(1),
        MouseButton::Middle => Some(2),
        MouseButton::Right => Some(3),
        MouseButton::Back => Some(8),
        MouseButton::Forward => Some(9),
        MouseButton::Other(n) => u8::try_from(n).ok().filter(|&v| v > 0),
    }
}
