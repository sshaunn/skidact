use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use cidre::{arc, cg};

use crate::error::{OsError, PermissionKind};
use crate::input::{ForegroundFocusConsent, ForegroundInputBackend, KeyCode, MouseButton};

#[derive(Debug, Clone)]
pub struct MacOsInputBackend {
    user_data: Option<i64>,
    flags: Arc<AtomicU64>,
}

impl MacOsInputBackend {
    pub fn new(_consent: &ForegroundFocusConsent) -> Self {
        Self {
            user_data: None,
            flags: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn with_user_data(_consent: &ForegroundFocusConsent, tag: i64) -> Self {
        Self {
            user_data: Some(tag),
            flags: Arc::new(AtomicU64::new(0)),
        }
    }

    fn apply_flags(&self, ev: &mut arc::R<cg::Event>) {
        let active = self.flags.load(Ordering::Acquire);
        if active != 0 {
            let merged = ev.flags().0 | active;
            ev.set_flags(cg::EventFlags(merged));
        }
    }

    fn post_event(&self, mut ev: arc::R<cg::Event>) {
        if let Some(tag) = self.user_data {
            ev.set_field_i64(cg::EventField::EVENT_SOURCE_USER_DATA, tag);
        }
        ev.post(cg::EventTapLocation::Hid);
    }

    fn post_key(&self, key: KeyCode, down: bool) -> Result<(), OsError> {
        ensure_permitted()?;
        let key = canonicalize_key(key);
        let mut ev = cg::Event::keyboard(None, map_key(key), down)
            .ok_or_else(|| OsError::ActionFailed("create keyboard event".into()))?;
        if let Some(mask) = modifier_flag(key) {
            let updated = if down {
                self.flags.fetch_or(mask.0, Ordering::AcqRel) | mask.0
            } else {
                self.flags.fetch_and(!mask.0, Ordering::AcqRel) & !mask.0
            };
            ev.set_type(cg::EventType::FLAGS_CHANGED);
            ev.set_flags(cg::EventFlags(updated));
        } else {
            self.apply_flags(&mut ev);
        }
        self.post_event(ev);
        Ok(())
    }
}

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
        c if c == k::LEFT_ARROW => KeyCode::Left,
        c if c == k::RIGHT_ARROW => KeyCode::Right,
        c if c == k::UP_ARROW => KeyCode::Up,
        c if c == k::DOWN_ARROW => KeyCode::Down,
        c if c == k::SHIFT || c == k::RIGHT_SHIFT => KeyCode::Shift,
        c if c == k::CONTROL || c == k::RIGHT_CONTROL => KeyCode::Control,
        c if c == k::OPTION || c == k::RIGHT_OPTION => KeyCode::Alt,
        c if c == k::COMMAND || c == k::RIGHT_COMMAND => KeyCode::Meta,
        _ => KeyCode::Raw(code),
    }
}

pub(crate) fn modifier_flag(key: KeyCode) -> Option<cg::EventFlags> {
    match canonicalize_key(key) {
        KeyCode::Shift => Some(cg::EventFlags::SHIFT),
        KeyCode::Control => Some(cg::EventFlags::CTRL),
        KeyCode::Alt => Some(cg::EventFlags::ALT),
        KeyCode::Meta => Some(cg::EventFlags::CMD),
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
        KeyCode::Left => k::LEFT_ARROW,
        KeyCode::Right => k::RIGHT_ARROW,
        KeyCode::Up => k::UP_ARROW,
        KeyCode::Down => k::DOWN_ARROW,
        KeyCode::Shift => k::SHIFT,
        KeyCode::Control => k::CONTROL,
        KeyCode::Alt => k::OPTION,
        KeyCode::Meta => k::COMMAND,
        KeyCode::Raw(code) => code,
    }
}

pub(crate) fn map_mouse(button: MouseButton, down: bool) -> (cg::EventType, cg::MouseButton) {
    match (button, down) {
        (MouseButton::Left, true) => (cg::EventType::LEFT_MOUSE_DOWN, cg::MouseButton::Left),
        (MouseButton::Left, false) => (cg::EventType::LEFT_MOUSE_UP, cg::MouseButton::Left),
        (MouseButton::Right, true) => (cg::EventType::RIGHT_MOUSE_DOWN, cg::MouseButton::Right),
        (MouseButton::Right, false) => (cg::EventType::RIGHT_MOUSE_UP, cg::MouseButton::Right),
        (MouseButton::Middle, true) => (cg::EventType::OHTER_MOUSE_DOWN, cg::MouseButton::Center),
        (MouseButton::Middle, false) => (cg::EventType::OHTER_MOUSE_UP, cg::MouseButton::Center),
    }
}

fn ensure_permitted() -> Result<(), OsError> {
    if cg::event::access::post_preflight() {
        Ok(())
    } else {
        Err(OsError::PermissionDenied(PermissionKind::InputPost))
    }
}

fn validate_coords(x: f64, y: f64) -> Result<(), OsError> {
    if !x.is_finite() || !y.is_finite() {
        return Err(OsError::InvalidInput("non-finite coordinates".into()));
    }
    Ok(())
}

impl ForegroundInputBackend for MacOsInputBackend {
    fn is_permitted(&self) -> bool {
        cg::event::access::post_preflight()
    }

    fn key_down(&self, key: KeyCode) -> Result<(), OsError> {
        self.post_key(key, true)
    }

    fn key_up(&self, key: KeyCode) -> Result<(), OsError> {
        self.post_key(key, false)
    }

    fn mouse_move(&self, x: f64, y: f64) -> Result<(), OsError> {
        validate_coords(x, y)?;
        ensure_permitted()?;
        let mut ev = cg::Event::mouse(
            None,
            cg::EventType::MOUSE_MOVED,
            cg::Point::new(x, y),
            cg::MouseButton::Left,
        )
        .ok_or_else(|| OsError::ActionFailed("create mouse_move event".into()))?;
        self.apply_flags(&mut ev);
        self.post_event(ev);
        Ok(())
    }

    fn mouse_down(&self, button: MouseButton, x: f64, y: f64) -> Result<(), OsError> {
        validate_coords(x, y)?;
        ensure_permitted()?;
        let (ev_type, cg_btn) = map_mouse(button, true);
        let mut ev = cg::Event::mouse(None, ev_type, cg::Point::new(x, y), cg_btn)
            .ok_or_else(|| OsError::ActionFailed("create mouse_down event".into()))?;
        self.apply_flags(&mut ev);
        self.post_event(ev);
        Ok(())
    }

    fn mouse_up(&self, button: MouseButton, x: f64, y: f64) -> Result<(), OsError> {
        validate_coords(x, y)?;
        ensure_permitted()?;
        let (ev_type, cg_btn) = map_mouse(button, false);
        let mut ev = cg::Event::mouse(None, ev_type, cg::Point::new(x, y), cg_btn)
            .ok_or_else(|| OsError::ActionFailed("create mouse_up event".into()))?;
        self.apply_flags(&mut ev);
        self.post_event(ev);
        Ok(())
    }

    fn scroll(&self, dx: i32, dy: i32) -> Result<(), OsError> {
        ensure_permitted()?;
        let mut ev = cg::Event::wheel_2(None, cg::ScrollEventUnit::Pixel, dy, dx)
            .ok_or_else(|| OsError::ActionFailed("create scroll event".into()))?;
        self.apply_flags(&mut ev);
        self.post_event(ev);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{canonicalize_key, map_key, map_mouse, modifier_flag, MacOsInputBackend};
    use crate::error::OsError;
    use crate::input::{ForegroundFocusConsent, ForegroundInputBackend, KeyCode, MouseButton};
    use cidre::cg;

    #[test]
    fn maps_all_key_codes_and_mouse_buttons() {
        let consent = ForegroundFocusConsent::acknowledge_focus_steal();
        let backend = MacOsInputBackend::new(&consent);
        let _ = MacOsInputBackend::with_user_data(&consent, 42);
        let keys = [
            KeyCode::A,
            KeyCode::B,
            KeyCode::C,
            KeyCode::D,
            KeyCode::E,
            KeyCode::F,
            KeyCode::G,
            KeyCode::H,
            KeyCode::I,
            KeyCode::J,
            KeyCode::K,
            KeyCode::L,
            KeyCode::M,
            KeyCode::N,
            KeyCode::O,
            KeyCode::P,
            KeyCode::Q,
            KeyCode::R,
            KeyCode::S,
            KeyCode::T,
            KeyCode::U,
            KeyCode::V,
            KeyCode::W,
            KeyCode::X,
            KeyCode::Y,
            KeyCode::Z,
            KeyCode::Num0,
            KeyCode::Num1,
            KeyCode::Num2,
            KeyCode::Num3,
            KeyCode::Num4,
            KeyCode::Num5,
            KeyCode::Num6,
            KeyCode::Num7,
            KeyCode::Num8,
            KeyCode::Num9,
            KeyCode::Return,
            KeyCode::Tab,
            KeyCode::Space,
            KeyCode::Escape,
            KeyCode::Backspace,
            KeyCode::Left,
            KeyCode::Right,
            KeyCode::Up,
            KeyCode::Down,
            KeyCode::Shift,
            KeyCode::Control,
            KeyCode::Alt,
            KeyCode::Meta,
            KeyCode::Raw(0xFE),
        ];
        for k in keys {
            let _ = map_key(k);
        }
        assert_eq!(map_key(KeyCode::Raw(0xFE)), 0xFE);
        assert_eq!(
            canonicalize_key(KeyCode::Raw(cg::key_code::ANSI_A)),
            KeyCode::A
        );
        assert_eq!(
            canonicalize_key(KeyCode::Raw(cg::key_code::RIGHT_SHIFT)),
            KeyCode::Shift
        );
        assert_eq!(modifier_flag(KeyCode::Shift), Some(cg::EventFlags::SHIFT));
        assert_eq!(modifier_flag(KeyCode::A), None);

        assert!(matches!(
            backend.mouse_move(f64::NAN, 0.0),
            Err(OsError::InvalidInput(_))
        ));

        for btn in [MouseButton::Left, MouseButton::Right, MouseButton::Middle] {
            let (down_t, cg_b1) = map_mouse(btn, true);
            let (up_t, cg_b2) = map_mouse(btn, false);
            assert_eq!(cg_b1, cg_b2);
            assert_ne!(down_t, up_t);
            let _ = cg::EventType::MOUSE_MOVED;
        }
    }
}
