use cidre::cg;
use core_graphics::event::{CGEvent, CGEventFlags, CGEventTapLocation, EventField};
use core_graphics::event_source::{CGEventSource, CGEventSourceStateID};

use crate::error::OsError;
use crate::input::{KeyCode, MouseButton};

const MAX_TYPE_TEXT_BYTES: usize = 4096;
const UTF16_CHUNK_LEN: usize = 20;

use cg::key_code as k;

macro_rules! cg_key_table {
    ($($kc:ident => $cg:ident),* $(,)?) => { &[$((KeyCode::$kc, k::$cg)),*] };
}

const KEY_MAP: &[(KeyCode, cg::KeyCode)] = cg_key_table! {
    A => ANSI_A, B => ANSI_B, C => ANSI_C, D => ANSI_D, E => ANSI_E, F => ANSI_F, G => ANSI_G,
    H => ANSI_H, I => ANSI_I, J => ANSI_J, K => ANSI_K, L => ANSI_L, M => ANSI_M, N => ANSI_N,
    O => ANSI_O, P => ANSI_P, Q => ANSI_Q, R => ANSI_R, S => ANSI_S, T => ANSI_T, U => ANSI_U,
    V => ANSI_V, W => ANSI_W, X => ANSI_X, Y => ANSI_Y, Z => ANSI_Z,
    Num0 => ANSI_0, Num1 => ANSI_1, Num2 => ANSI_2, Num3 => ANSI_3, Num4 => ANSI_4,
    Num5 => ANSI_5, Num6 => ANSI_6, Num7 => ANSI_7, Num8 => ANSI_8, Num9 => ANSI_9,
    Return => RETURN, Tab => TAB, Space => SPACE, Escape => ESCAPE, Backspace => DELETE,
    ForwardDelete => FORWARD_DELETE, Home => HOME, End => END, PageUp => PAGE_UP,
    PageDown => PAGE_DOWN, CapsLock => CAPS_LOCK,
    Left => LEFT_ARROW, Right => RIGHT_ARROW, Up => UP_ARROW, Down => DOWN_ARROW,
    Shift => SHIFT, RightShift => RIGHT_SHIFT, Control => CONTROL, RightControl => RIGHT_CONTROL,
    Alt => OPTION, RightAlt => RIGHT_OPTION, Meta => COMMAND, RightMeta => RIGHT_COMMAND,
    F1 => F1, F2 => F2, F3 => F3, F4 => F4, F5 => F5, F6 => F6,
    F7 => F7, F8 => F8, F9 => F9, F10 => F10, F11 => F11, F12 => F12,
    Minus => ANSI_MINUS, Equal => ANSI_EQUAL, LeftBracket => ANSI_LEFT_BRACKET,
    RightBracket => ANSI_RIGHT_BRACKET, Backslash => ANSI_BACKSLASH, Semicolon => ANSI_SEMICOLON,
    Quote => ANSI_QUOTE, Comma => ANSI_COMMA, Period => ANSI_PERIOD, Slash => ANSI_SLASH,
    Grave => ANSI_GRAVE,
};

pub(crate) fn modifier_flag(key: KeyCode) -> Option<cg::EventFlags> {
    match crate::input::canonicalize_key(key) {
        KeyCode::Shift | KeyCode::RightShift => Some(cg::EventFlags::SHIFT),
        KeyCode::Control | KeyCode::RightControl => Some(cg::EventFlags::CTRL),
        KeyCode::Alt | KeyCode::RightAlt => Some(cg::EventFlags::ALT),
        KeyCode::Meta | KeyCode::RightMeta => Some(cg::EventFlags::CMD),
        KeyCode::CapsLock => Some(cg::EventFlags::ALPHA_SHIFT),
        _ => None,
    }
}

pub(crate) fn map_key(key: KeyCode) -> Option<cg::KeyCode> {
    match crate::input::canonicalize_key(key) {
        KeyCode::Raw(_) => None,
        other => KEY_MAP
            .iter()
            .find_map(|&(kc, cg_code)| (kc == other).then_some(cg_code)),
    }
}

pub(crate) fn map_mouse(button: MouseButton, down: bool) -> (cg::EventType, cg::MouseButton) {
    match (button, down) {
        (MouseButton::Left, true) => (cg::EventType::LEFT_MOUSE_DOWN, cg::MouseButton::Left),
        (MouseButton::Left, false) => (cg::EventType::LEFT_MOUSE_UP, cg::MouseButton::Left),
        (MouseButton::Right, true) => (cg::EventType::RIGHT_MOUSE_DOWN, cg::MouseButton::Right),
        (MouseButton::Right, false) => (cg::EventType::RIGHT_MOUSE_UP, cg::MouseButton::Right),
        (
            MouseButton::Middle | MouseButton::Back | MouseButton::Forward | MouseButton::Other(_),
            true,
        ) => (cg::EventType::OHTER_MOUSE_DOWN, cg::MouseButton::Center),
        (
            MouseButton::Middle | MouseButton::Back | MouseButton::Forward | MouseButton::Other(_),
            false,
        ) => (cg::EventType::OHTER_MOUSE_UP, cg::MouseButton::Center),
    }
}

pub(crate) fn map_drag(button: MouseButton) -> (cg::EventType, cg::MouseButton) {
    match button {
        MouseButton::Left => (cg::EventType::LEFT_MOUSE_DRAGGED, cg::MouseButton::Left),
        MouseButton::Right => (cg::EventType::RIGHT_MOUSE_DRAGGED, cg::MouseButton::Right),
        MouseButton::Middle | MouseButton::Back | MouseButton::Forward | MouseButton::Other(_) => {
            (cg::EventType::OTHER_MOUSE_DRAGGED, cg::MouseButton::Center)
        }
    }
}

pub(crate) fn mouse_button_number(button: MouseButton) -> Option<i64> {
    match button {
        MouseButton::Left | MouseButton::Right | MouseButton::Middle => None,
        MouseButton::Back => Some(3),
        MouseButton::Forward => Some(4),
        MouseButton::Other(n) => Some(i64::from(n)),
    }
}

pub(crate) fn chunk_utf16_no_surrogate_split(units: &[u16], max_len: usize) -> Vec<&[u16]> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let cap = max_len.max(2);
    while start < units.len() {
        let mut end = start.saturating_add(cap).min(units.len());
        if end < units.len()
            && end > start + 1
            && let Some(&last) = units.get(end - 1)
            && (0xD800..=0xDBFF).contains(&last)
        {
            end -= 1;
        }
        if let Some(slice) = units.get(start..end) {
            out.push(slice);
        }
        start = end;
    }
    out
}

pub(crate) fn post_unicode_text(text: &str, user_data: Option<i64>) -> Result<(), OsError> {
    if text.contains('\0') {
        return Err(OsError::invalid_input("NUL byte in type_text"));
    }
    if text.len() > MAX_TYPE_TEXT_BYTES {
        return Err(OsError::invalid_input(format!(
            "type_text exceeds {MAX_TYPE_TEXT_BYTES} bytes"
        )));
    }
    if text.is_empty() {
        return Ok(());
    }
    let utf16: Vec<u16> = text.encode_utf16().collect();
    let source = CGEventSource::new(CGEventSourceStateID::Private)
        .map_err(|()| OsError::action_failed("create CGEventSource"))?;
    for chunk in chunk_utf16_no_surrogate_split(&utf16, UTF16_CHUNK_LEN) {
        for down in [true, false] {
            let ev = CGEvent::new_keyboard_event(source.clone(), 0, down)
                .map_err(|()| OsError::action_failed("create unicode CGEvent"))?;
            ev.set_flags(CGEventFlags::CGEventFlagNull);
            ev.set_string_from_utf16_unchecked(chunk);
            if let Some(tag) = user_data {
                ev.set_integer_value_field(EventField::EVENT_SOURCE_USER_DATA, tag);
            }
            ev.post(CGEventTapLocation::HID);
        }
    }
    Ok(())
}
