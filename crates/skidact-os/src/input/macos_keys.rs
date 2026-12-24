use cidre::cg;
use core_graphics::event::{CGEvent, CGEventFlags, CGEventTapLocation, EventField};
use core_graphics::event_source::{CGEventSource, CGEventSourceStateID};

use crate::error::OsError;
use crate::input::{KeyCode, MouseButton};

const MAX_TYPE_TEXT_BYTES: usize = 4096;
const UTF16_CHUNK_LEN: usize = 20;

pub(crate) fn canonicalize_key(key: KeyCode) -> KeyCode {
    use cg::key_code as k;
    let KeyCode::Raw(code) = key else {
        return key;
    };
    match code {
        c if c == k::ANSI_A => KeyCode::A,
        c if c == k::ANSI_B => KeyCode::B,
        c if c == k::ANSI_C => KeyCode::C,
        c if c == k::ANSI_D => KeyCode::D,
        c if c == k::ANSI_E => KeyCode::E,
        c if c == k::ANSI_F => KeyCode::F,
        c if c == k::ANSI_G => KeyCode::G,
        c if c == k::ANSI_H => KeyCode::H,
        c if c == k::ANSI_I => KeyCode::I,
        c if c == k::ANSI_J => KeyCode::J,
        c if c == k::ANSI_K => KeyCode::K,
        c if c == k::ANSI_L => KeyCode::L,
        c if c == k::ANSI_M => KeyCode::M,
        c if c == k::ANSI_N => KeyCode::N,
        c if c == k::ANSI_O => KeyCode::O,
        c if c == k::ANSI_P => KeyCode::P,
        c if c == k::ANSI_Q => KeyCode::Q,
        c if c == k::ANSI_R => KeyCode::R,
        c if c == k::ANSI_S => KeyCode::S,
        c if c == k::ANSI_T => KeyCode::T,
        c if c == k::ANSI_U => KeyCode::U,
        c if c == k::ANSI_V => KeyCode::V,
        c if c == k::ANSI_W => KeyCode::W,
        c if c == k::ANSI_X => KeyCode::X,
        c if c == k::ANSI_Y => KeyCode::Y,
        c if c == k::ANSI_Z => KeyCode::Z,
        c if c == k::ANSI_0 => KeyCode::Num0,
        c if c == k::ANSI_1 => KeyCode::Num1,
        c if c == k::ANSI_2 => KeyCode::Num2,
        c if c == k::ANSI_3 => KeyCode::Num3,
        c if c == k::ANSI_4 => KeyCode::Num4,
        c if c == k::ANSI_5 => KeyCode::Num5,
        c if c == k::ANSI_6 => KeyCode::Num6,
        c if c == k::ANSI_7 => KeyCode::Num7,
        c if c == k::ANSI_8 => KeyCode::Num8,
        c if c == k::ANSI_9 => KeyCode::Num9,
        c if c == k::RETURN => KeyCode::Return,
        c if c == k::TAB => KeyCode::Tab,
        c if c == k::SPACE => KeyCode::Space,
        c if c == k::ESCAPE => KeyCode::Escape,
        c if c == k::DELETE => KeyCode::Backspace,
        c if c == k::FORWARD_DELETE => KeyCode::ForwardDelete,
        c if c == k::HOME => KeyCode::Home,
        c if c == k::END => KeyCode::End,
        c if c == k::PAGE_UP => KeyCode::PageUp,
        c if c == k::PAGE_DOWN => KeyCode::PageDown,
        c if c == k::CAPS_LOCK => KeyCode::CapsLock,
        c if c == k::LEFT_ARROW => KeyCode::Left,
        c if c == k::RIGHT_ARROW => KeyCode::Right,
        c if c == k::UP_ARROW => KeyCode::Up,
        c if c == k::DOWN_ARROW => KeyCode::Down,
        c if c == k::SHIFT => KeyCode::Shift,
        c if c == k::RIGHT_SHIFT => KeyCode::RightShift,
        c if c == k::CONTROL => KeyCode::Control,
        c if c == k::RIGHT_CONTROL => KeyCode::RightControl,
        c if c == k::OPTION => KeyCode::Alt,
        c if c == k::RIGHT_OPTION => KeyCode::RightAlt,
        c if c == k::COMMAND => KeyCode::Meta,
        c if c == k::RIGHT_COMMAND => KeyCode::RightMeta,
        _ => KeyCode::Raw(code),
    }
}

pub(crate) fn modifier_flag(key: KeyCode) -> Option<cg::EventFlags> {
    match canonicalize_key(key) {
        KeyCode::Shift | KeyCode::RightShift => Some(cg::EventFlags::SHIFT),
        KeyCode::Control | KeyCode::RightControl => Some(cg::EventFlags::CTRL),
        KeyCode::Alt | KeyCode::RightAlt => Some(cg::EventFlags::ALT),
        KeyCode::Meta | KeyCode::RightMeta => Some(cg::EventFlags::CMD),
        KeyCode::CapsLock => Some(cg::EventFlags::ALPHA_SHIFT),
        _ => None,
    }
}

pub(crate) fn map_key(key: KeyCode) -> cg::KeyCode {
    use cg::key_code as k;
    match key {
        KeyCode::A => k::ANSI_A,
        KeyCode::B => k::ANSI_B,
        KeyCode::C => k::ANSI_C,
        KeyCode::D => k::ANSI_D,
        KeyCode::E => k::ANSI_E,
        KeyCode::F => k::ANSI_F,
        KeyCode::G => k::ANSI_G,
        KeyCode::H => k::ANSI_H,
        KeyCode::I => k::ANSI_I,
        KeyCode::J => k::ANSI_J,
        KeyCode::K => k::ANSI_K,
        KeyCode::L => k::ANSI_L,
        KeyCode::M => k::ANSI_M,
        KeyCode::N => k::ANSI_N,
        KeyCode::O => k::ANSI_O,
        KeyCode::P => k::ANSI_P,
        KeyCode::Q => k::ANSI_Q,
        KeyCode::R => k::ANSI_R,
        KeyCode::S => k::ANSI_S,
        KeyCode::T => k::ANSI_T,
        KeyCode::U => k::ANSI_U,
        KeyCode::V => k::ANSI_V,
        KeyCode::W => k::ANSI_W,
        KeyCode::X => k::ANSI_X,
        KeyCode::Y => k::ANSI_Y,
        KeyCode::Z => k::ANSI_Z,
        KeyCode::Num0 => k::ANSI_0,
        KeyCode::Num1 => k::ANSI_1,
        KeyCode::Num2 => k::ANSI_2,
        KeyCode::Num3 => k::ANSI_3,
        KeyCode::Num4 => k::ANSI_4,
        KeyCode::Num5 => k::ANSI_5,
        KeyCode::Num6 => k::ANSI_6,
        KeyCode::Num7 => k::ANSI_7,
        KeyCode::Num8 => k::ANSI_8,
        KeyCode::Num9 => k::ANSI_9,
        KeyCode::Return => k::RETURN,
        KeyCode::Tab => k::TAB,
        KeyCode::Space => k::SPACE,
        KeyCode::Escape => k::ESCAPE,
        KeyCode::Backspace => k::DELETE,
        KeyCode::ForwardDelete => k::FORWARD_DELETE,
        KeyCode::Home => k::HOME,
        KeyCode::End => k::END,
        KeyCode::PageUp => k::PAGE_UP,
        KeyCode::PageDown => k::PAGE_DOWN,
        KeyCode::CapsLock => k::CAPS_LOCK,
        KeyCode::Left => k::LEFT_ARROW,
        KeyCode::Right => k::RIGHT_ARROW,
        KeyCode::Up => k::UP_ARROW,
        KeyCode::Down => k::DOWN_ARROW,
        KeyCode::Shift => k::SHIFT,
        KeyCode::RightShift => k::RIGHT_SHIFT,
        KeyCode::Control => k::CONTROL,
        KeyCode::RightControl => k::RIGHT_CONTROL,
        KeyCode::Alt => k::OPTION,
        KeyCode::RightAlt => k::RIGHT_OPTION,
        KeyCode::Meta => k::COMMAND,
        KeyCode::RightMeta => k::RIGHT_COMMAND,
        KeyCode::F1 => k::F1,
        KeyCode::F2 => k::F2,
        KeyCode::F3 => k::F3,
        KeyCode::F4 => k::F4,
        KeyCode::F5 => k::F5,
        KeyCode::F6 => k::F6,
        KeyCode::F7 => k::F7,
        KeyCode::F8 => k::F8,
        KeyCode::F9 => k::F9,
        KeyCode::F10 => k::F10,
        KeyCode::F11 => k::F11,
        KeyCode::F12 => k::F12,
        KeyCode::Minus => k::ANSI_MINUS,
        KeyCode::Equal => k::ANSI_EQUAL,
        KeyCode::LeftBracket => k::ANSI_LEFT_BRACKET,
        KeyCode::RightBracket => k::ANSI_RIGHT_BRACKET,
        KeyCode::Backslash => k::ANSI_BACKSLASH,
        KeyCode::Semicolon => k::ANSI_SEMICOLON,
        KeyCode::Quote => k::ANSI_QUOTE,
        KeyCode::Comma => k::ANSI_COMMA,
        KeyCode::Period => k::ANSI_PERIOD,
        KeyCode::Slash => k::ANSI_SLASH,
        KeyCode::Grave => k::ANSI_GRAVE,
        KeyCode::Raw(code) => code,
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
        if end < units.len() && end > start + 1 {
            if let Some(&last) = units.get(end - 1) {
                if (0xD800..=0xDBFF).contains(&last) {
                    end -= 1;
                }
            }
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
        return Err(OsError::InvalidInput("NUL byte in type_text".into()));
    }
    if text.len() > MAX_TYPE_TEXT_BYTES {
        return Err(OsError::InvalidInput(format!(
            "type_text exceeds {MAX_TYPE_TEXT_BYTES} bytes"
        )));
    }
    if text.is_empty() {
        return Ok(());
    }
    let utf16: Vec<u16> = text.encode_utf16().collect();
    let source = CGEventSource::new(CGEventSourceStateID::Private)
        .map_err(|()| OsError::ActionFailed("create CGEventSource".into()))?;
    for chunk in chunk_utf16_no_surrogate_split(&utf16, UTF16_CHUNK_LEN) {
        for down in [true, false] {
            let ev = CGEvent::new_keyboard_event(source.clone(), 0, down)
                .map_err(|()| OsError::ActionFailed("create unicode CGEvent".into()))?;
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
