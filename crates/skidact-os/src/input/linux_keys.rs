use crate::error::OsError;
use crate::input::{KeyCode, MouseButton};

macro_rules! keysym_table {
    ($($k:ident => $v:expr),* $(,)?) => { &[$((KeyCode::$k, $v)),*] };
}

const KEYSYM_MAP: &[(KeyCode, u32)] = keysym_table! {
    A => 0x0061, B => 0x0062, C => 0x0063, D => 0x0064, E => 0x0065, F => 0x0066, G => 0x0067,
    H => 0x0068, I => 0x0069, J => 0x006a, K => 0x006b, L => 0x006c, M => 0x006d, N => 0x006e,
    O => 0x006f, P => 0x0070, Q => 0x0071, R => 0x0072, S => 0x0073, T => 0x0074, U => 0x0075,
    V => 0x0076, W => 0x0077, X => 0x0078, Y => 0x0079, Z => 0x007a,
    Num0 => 0x0030, Num1 => 0x0031, Num2 => 0x0032, Num3 => 0x0033, Num4 => 0x0034,
    Num5 => 0x0035, Num6 => 0x0036, Num7 => 0x0037, Num8 => 0x0038, Num9 => 0x0039,
    Return => 0xff0d, Tab => 0xff09, Space => 0x0020, Escape => 0xff1b, Backspace => 0xff08,
    Left => 0xff51, Right => 0xff53, Up => 0xff52, Down => 0xff54,
    Shift => 0xffe1, RightShift => 0xffe2, Control => 0xffe3, RightControl => 0xffe4,
    Alt => 0xffe9, RightAlt => 0xffea, Meta => 0xffeb, RightMeta => 0xffec, CapsLock => 0xffe5,
    ForwardDelete => 0xffff, Home => 0xff50, End => 0xff57, PageUp => 0xff55, PageDown => 0xff56,
    F1 => 0xffbe, F2 => 0xffbf, F3 => 0xffc0, F4 => 0xffc1, F5 => 0xffc2, F6 => 0xffc3,
    F7 => 0xffc4, F8 => 0xffc5, F9 => 0xffc6, F10 => 0xffc7, F11 => 0xffc8, F12 => 0xffc9,
    Minus => 0x002d, Equal => 0x003d, LeftBracket => 0x005b, RightBracket => 0x005d,
    Backslash => 0x005c, Semicolon => 0x003b, Quote => 0x0027, Comma => 0x002c,
    Period => 0x002e, Slash => 0x002f, Grave => 0x0060,
};

pub(crate) fn keycode_to_keysym(key: KeyCode) -> Option<u32> {
    KEYSYM_MAP
        .iter()
        .find_map(|&(kc, sym)| (kc == key).then_some(sym))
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

pub(crate) fn lookup_keycode_in_map(
    min_kc: u8,
    per_kc: usize,
    syms: &[u32],
    keysym: u32,
) -> Result<(u8, bool), OsError> {
    let num_kcs = syms.len() / per_kc;
    for col in 0..per_kc.min(2) {
        for idx in 0..num_kcs {
            if syms.get(idx * per_kc + col) == Some(&keysym) {
                return Ok((
                    min_kc.saturating_add(u8::try_from(idx).unwrap_or(0)),
                    col == 1,
                ));
            }
        }
    }
    // X11 implicit uppercase: when col-1 is NoSymbol (0) and col-0 is lowercase ASCII, Shift+kc yields uppercase.
    if (0x0041..=0x005a).contains(&keysym) {
        let lower = keysym + 0x20;
        for idx in 0..num_kcs {
            let base = idx * per_kc;
            let col1 = if per_kc >= 2 {
                syms.get(base + 1).copied().unwrap_or(0)
            } else {
                0
            };
            if syms.get(base) == Some(&lower) && col1 == 0 {
                return Ok((min_kc.saturating_add(u8::try_from(idx).unwrap_or(0)), true));
            }
        }
    }
    Err(OsError::invalid_input(format!(
        "unmapped X11 keysym 0x{keysym:x}"
    )))
}
