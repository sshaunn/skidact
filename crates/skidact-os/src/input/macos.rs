use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use cidre::{arc, cg};

use crate::error::{OsError, PermissionKind};
use crate::input::macos_keys::{map_drag, map_key, map_mouse, modifier_flag, post_unicode_text};
use crate::input::{
    ForegroundFocusConsent, ForegroundInputBackend, KeyCode, MouseButton, ScrollUnit,
};

pub(crate) use crate::input::macos_keys::canonicalize_key;

#[derive(Debug, Clone)]
pub struct MacOsInputBackend {
    user_data: Option<i64>,
    flags: Arc<AtomicU64>,
    held_button: Arc<Mutex<Option<MouseButton>>>,
}

impl MacOsInputBackend {
    pub fn new(_consent: &ForegroundFocusConsent) -> Self {
        Self {
            user_data: None,
            flags: Arc::new(AtomicU64::new(0)),
            held_button: Arc::new(Mutex::new(None)),
        }
    }

    pub fn with_user_data(_consent: &ForegroundFocusConsent, tag: i64) -> Self {
        Self {
            user_data: Some(tag),
            flags: Arc::new(AtomicU64::new(0)),
            held_button: Arc::new(Mutex::new(None)),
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

    fn active_drag_button(&self) -> Option<MouseButton> {
        self.held_button.lock().ok().and_then(|g| *g)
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
        let (ev_type, cg_btn) = self.active_drag_button().map_or(
            (cg::EventType::MOUSE_MOVED, cg::MouseButton::Left),
            map_drag,
        );
        let mut ev = cg::Event::mouse(None, ev_type, cg::Point::new(x, y), cg_btn)
            .ok_or_else(|| OsError::ActionFailed("create mouse_move event".into()))?;
        self.apply_flags(&mut ev);
        self.post_event(ev);
        Ok(())
    }

    fn mouse_down(&self, button: MouseButton, x: f64, y: f64) -> Result<(), OsError> {
        self.mouse_down_with_clicks(button, x, y, 1)
    }

    fn mouse_down_with_clicks(
        &self,
        button: MouseButton,
        x: f64,
        y: f64,
        click_count: u32,
    ) -> Result<(), OsError> {
        validate_coords(x, y)?;
        ensure_permitted()?;
        let (ev_type, cg_btn) = map_mouse(button, true);
        let mut ev = cg::Event::mouse(None, ev_type, cg::Point::new(x, y), cg_btn)
            .ok_or_else(|| OsError::ActionFailed("create mouse_down event".into()))?;
        ev.set_field_i64(
            cg::EventField::MOUSE_EVENT_CLICK_STATE,
            i64::from(click_count.max(1)),
        );
        self.apply_flags(&mut ev);
        if let Ok(mut g) = self.held_button.lock() {
            *g = Some(button);
        }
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
        if let Ok(mut g) = self.held_button.lock() {
            if *g == Some(button) {
                *g = None;
            }
        }
        self.post_event(ev);
        Ok(())
    }

    fn scroll(&self, dx: i32, dy: i32) -> Result<(), OsError> {
        self.scroll_with_unit(dx, dy, ScrollUnit::Pixel)
    }

    fn scroll_with_unit(&self, dx: i32, dy: i32, unit: ScrollUnit) -> Result<(), OsError> {
        ensure_permitted()?;
        let cg_unit = match unit {
            ScrollUnit::Pixel => cg::ScrollEventUnit::Pixel,
            ScrollUnit::Line => cg::ScrollEventUnit::Line,
        };
        let mut ev = cg::Event::wheel_2(None, cg_unit, dy, dx)
            .ok_or_else(|| OsError::ActionFailed("create scroll event".into()))?;
        self.apply_flags(&mut ev);
        self.post_event(ev);
        Ok(())
    }

    fn type_text(&self, text: &str) -> Result<(), OsError> {
        ensure_permitted()?;
        post_unicode_text(text, self.user_data)
    }

    fn cursor_position(&self) -> Result<(f64, f64), OsError> {
        let src = core_graphics::event_source::CGEventSource::new(
            core_graphics::event_source::CGEventSourceStateID::HIDSystemState,
        )
        .map_err(|()| OsError::ActionFailed("create CGEventSource".into()))?;
        let ev = core_graphics::event::CGEvent::new(src)
            .map_err(|()| OsError::ActionFailed("create dummy CGEvent".into()))?;
        let pt = ev.location();
        Ok((pt.x, pt.y))
    }
}

#[cfg(test)]
mod tests {
    use super::{canonicalize_key, map_drag, map_key, map_mouse, modifier_flag, MacOsInputBackend};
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
            KeyCode::Z,
            KeyCode::Num0,
            KeyCode::Num9,
            KeyCode::Return,
            KeyCode::Tab,
            KeyCode::Space,
            KeyCode::Escape,
            KeyCode::Backspace,
            KeyCode::ForwardDelete,
            KeyCode::Home,
            KeyCode::End,
            KeyCode::PageUp,
            KeyCode::PageDown,
            KeyCode::CapsLock,
            KeyCode::F1,
            KeyCode::F12,
            KeyCode::Minus,
            KeyCode::Grave,
            KeyCode::Shift,
            KeyCode::RightShift,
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

        for btn in [
            MouseButton::Left,
            MouseButton::Right,
            MouseButton::Middle,
            MouseButton::Back,
            MouseButton::Forward,
            MouseButton::Other(4),
        ] {
            let (down_t, cg_b1) = map_mouse(btn, true);
            let (up_t, cg_b2) = map_mouse(btn, false);
            let (drag_t, cg_b3) = map_drag(btn);
            assert_eq!(cg_b1, cg_b2);
            assert_eq!(cg_b1, cg_b3);
            assert_ne!(down_t, up_t);
            assert_ne!(drag_t, up_t);
        }
    }
}
