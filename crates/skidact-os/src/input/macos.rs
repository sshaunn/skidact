use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use cidre::{arc, cg};

use crate::error::{OsError, PermissionKind};
use crate::input::macos_keys::{
    map_drag, map_key, map_mouse, modifier_flag, mouse_button_number, post_unicode_text,
};
use crate::input::{
    CursorPosition, ForegroundFocusConsent, ForegroundInputBackend, InputEvent, KeyCode,
    MouseButton, ScrollUnit, canonicalize_key, validate_coords,
};

#[derive(Debug, Clone)]
pub struct MacOsInputBackend {
    user_data: Option<i64>,
    held_mods: Arc<Mutex<HashSet<KeyCode>>>,
    caps_lock_active: Arc<AtomicBool>,
    held_buttons: Arc<Mutex<Vec<(MouseButton, u32)>>>,
}

impl MacOsInputBackend {
    fn make(user_data: Option<i64>) -> Self {
        Self {
            user_data,
            held_mods: Arc::new(Mutex::new(HashSet::new())),
            caps_lock_active: Arc::new(AtomicBool::new(false)),
            held_buttons: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub fn new(_consent: &ForegroundFocusConsent) -> Self {
        Self::make(None)
    }

    pub fn with_user_data(_consent: &ForegroundFocusConsent, tag: i64) -> Self {
        Self::make(Some(tag))
    }

    fn private_src() -> Option<arc::R<cg::EventSrc>> {
        cg::EventSrc::with_state(cg::EventSrcState::Private)
    }

    fn active_flags(&self) -> u64 {
        let mut mask = if self.caps_lock_active.load(Ordering::Acquire) {
            cg::EventFlags::ALPHA_SHIFT.0
        } else {
            0
        };
        if let Ok(g) = self.held_mods.lock() {
            for &k in g.iter() {
                if let Some(flag) = modifier_flag(k) {
                    mask |= flag.0;
                }
            }
        }
        mask
    }

    fn apply_flags(&self, ev: &mut arc::R<cg::Event>) {
        ev.set_flags(cg::EventFlags(self.active_flags()));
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
        let cg_code = map_key(key)
            .ok_or_else(|| OsError::invalid_input(format!("unmapped HID key code: {key:?}")))?;
        let src = Self::private_src();
        let mut ev = cg::Event::keyboard(src.as_deref(), cg_code, down)
            .ok_or_else(|| OsError::action_failed("create keyboard event"))?;
        if key == KeyCode::CapsLock {
            if down {
                let prev = self.caps_lock_active.fetch_xor(true, Ordering::AcqRel);
                let _ = prev;
            }
            ev.set_type(cg::EventType::FLAGS_CHANGED);
            self.apply_flags(&mut ev);
        } else if modifier_flag(key).is_some() {
            if let Ok(mut g) = self.held_mods.lock() {
                if down {
                    g.insert(key);
                } else {
                    g.remove(&key);
                }
            }
            ev.set_type(cg::EventType::FLAGS_CHANGED);
            self.apply_flags(&mut ev);
        } else {
            self.apply_flags(&mut ev);
        }
        self.post_event(ev);
        Ok(())
    }

    fn top_drag_button(&self) -> Option<(MouseButton, u32)> {
        self.held_buttons
            .lock()
            .ok()
            .and_then(|g| g.last().copied())
    }

    fn post_mouse_move(&self, x: f64, y: f64, delta: Option<(i32, i32)>) -> Result<(), OsError> {
        validate_coords(x, y)?;
        ensure_permitted()?;
        let src = Self::private_src();
        let drag = self.top_drag_button();
        let (ev_type, cg_btn) = drag.map_or(
            (cg::EventType::MOUSE_MOVED, cg::MouseButton::Left),
            |(b, _)| map_drag(b),
        );
        let mut ev = cg::Event::mouse(src.as_deref(), ev_type, cg::Point::new(x, y), cg_btn)
            .ok_or_else(|| OsError::action_failed("create mouse_move event"))?;
        if let Some((dx, dy)) = delta {
            ev.set_field_i64(cg::EventField::MOUSE_EVENT_DELTA_X, i64::from(dx));
            ev.set_field_i64(cg::EventField::MOUSE_EVENT_DELTA_Y, i64::from(dy));
        }
        if let Some((btn, clicks)) = drag {
            ev.set_field_i64(cg::EventField::MOUSE_EVENT_CLICK_STATE, i64::from(clicks));
            if let Some(num) = mouse_button_number(btn) {
                ev.set_field_i64(cg::EventField::MOUSE_EVENT_BUTTON_NUMBER, num);
            }
        }
        self.apply_flags(&mut ev);
        self.post_event(ev);
        Ok(())
    }

    fn post_mouse_button(
        &self,
        button: MouseButton,
        x: f64,
        y: f64,
        down_clicks: Option<u32>,
    ) -> Result<(), OsError> {
        validate_coords(x, y)?;
        ensure_permitted()?;
        let down = down_clicks.is_some();
        let clicks = match down_clicks {
            Some(c) => c.max(1),
            None => self
                .held_buttons
                .lock()
                .ok()
                .and_then(|mut g| {
                    g.iter()
                        .rposition(|(b, _)| *b == button)
                        .map(|idx| g.remove(idx).1)
                })
                .unwrap_or(1),
        };
        let src = Self::private_src();
        let (ev_type, cg_btn) = map_mouse(button, down);
        let mut ev = cg::Event::mouse(src.as_deref(), ev_type, cg::Point::new(x, y), cg_btn)
            .ok_or_else(|| OsError::action_failed("create mouse button event"))?;
        ev.set_field_i64(cg::EventField::MOUSE_EVENT_CLICK_STATE, i64::from(clicks));
        if let Some(num) = mouse_button_number(button) {
            ev.set_field_i64(cg::EventField::MOUSE_EVENT_BUTTON_NUMBER, num);
        }
        self.apply_flags(&mut ev);
        if down && let Ok(mut g) = self.held_buttons.lock() {
            g.retain(|(b, _)| *b != button);
            g.push((button, clicks));
        }
        self.post_event(ev);
        Ok(())
    }
}

fn ensure_permitted() -> Result<(), OsError> {
    if cg::event::access::post_preflight() {
        Ok(())
    } else {
        Err(OsError::permission_denied(PermissionKind::InputPost))
    }
}

impl ForegroundInputBackend for MacOsInputBackend {
    fn is_permitted(&self) -> bool {
        cg::event::access::post_preflight()
    }

    fn send_event(&self, event: InputEvent) -> Result<(), OsError> {
        match event {
            InputEvent::KeyDown(key) => self.post_key(key, true),
            InputEvent::KeyUp(key) => self.post_key(key, false),
            InputEvent::MouseMove { x, y } => self.post_mouse_move(x, y, None),
            InputEvent::MouseMoveRelative { dx, dy } => {
                ensure_permitted()?;
                let cur = self.cursor_position()?;
                self.post_mouse_move(
                    cur.x() + f64::from(dx),
                    cur.y() + f64::from(dy),
                    Some((dx, dy)),
                )
            }
            InputEvent::MouseDown {
                button,
                x,
                y,
                click_count,
            } => self.post_mouse_button(button, x, y, Some(click_count)),
            InputEvent::MouseUp { button, x, y } => self.post_mouse_button(button, x, y, None),
            InputEvent::Scroll { dx, dy, unit } => {
                ensure_permitted()?;
                let cg_unit = match unit {
                    ScrollUnit::Pixel => cg::ScrollEventUnit::Pixel,
                    ScrollUnit::Line => cg::ScrollEventUnit::Line,
                };
                let src = Self::private_src();
                let mut ev = cg::Event::wheel_2(src.as_deref(), cg_unit, dy, dx)
                    .ok_or_else(|| OsError::action_failed("create scroll event"))?;
                self.apply_flags(&mut ev);
                self.post_event(ev);
                Ok(())
            }
            InputEvent::TypeText(text) => {
                ensure_permitted()?;
                post_unicode_text(&text, self.user_data)
            }
        }
    }

    fn cursor_position(&self) -> Result<CursorPosition, OsError> {
        let src = cg::EventSrc::with_state(cg::EventSrcState::HidSys)
            .ok_or_else(|| OsError::action_failed("create CGEventSource"))?;
        let ev = cg::Event::with_src(Some(&src))
            .ok_or_else(|| OsError::action_failed("create dummy CGEvent"))?;
        let pt = ev.location();
        Ok(CursorPosition::new(pt.x, pt.y))
    }
}

#[cfg(test)]
mod tests {
    use super::{MacOsInputBackend, canonicalize_key, map_drag, map_key, map_mouse, modifier_flag};
    use crate::error::OsErrorKind;
    use crate::input::macos_keys::{chunk_utf16_no_surrogate_split, mouse_button_number};
    use crate::input::{
        ForegroundFocusConsent, ForegroundInputBackend, InputEvent, KeyCode, MouseButton,
    };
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
        assert_eq!(map_key(KeyCode::Raw(0xFE)), None);
        assert_eq!(map_key(KeyCode::Raw(0x00)), None);
        assert_eq!(map_key(KeyCode::Raw(0x04)), Some(cg::key_code::ANSI_A));
        assert_eq!(map_key(KeyCode::Raw(0x2C)), Some(cg::key_code::SPACE));
        assert_eq!(canonicalize_key(KeyCode::Raw(0x00)), KeyCode::Raw(0x00));
        assert_eq!(canonicalize_key(KeyCode::Raw(0x04)), KeyCode::A);
        assert_eq!(canonicalize_key(KeyCode::Raw(0x2C)), KeyCode::Space);
        assert_eq!(canonicalize_key(KeyCode::Raw(0x3C)), KeyCode::F3);
        assert_eq!(canonicalize_key(KeyCode::Raw(0xE5)), KeyCode::RightShift);
        assert_eq!(modifier_flag(KeyCode::Shift), Some(cg::EventFlags::SHIFT));
        assert_eq!(modifier_flag(KeyCode::A), None);
        assert_eq!(mouse_button_number(MouseButton::Back), Some(3));
        assert_eq!(mouse_button_number(MouseButton::Forward), Some(4));
        assert_eq!(mouse_button_number(MouseButton::Other(7)), Some(7));
        assert_eq!(mouse_button_number(MouseButton::Left), None);

        // Surrogate pair at boundary (19 ASCII + 1 emoji = 21 UTF-16 code units) must split [19, 2].
        let s = format!("{}😀", "a".repeat(19));
        let units: Vec<u16> = s.encode_utf16().collect();
        let chunks = chunk_utf16_no_surrogate_split(&units, 20);
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].len(), 19);
        assert_eq!(chunks[1].len(), 2);

        assert_eq!(
            backend
                .send_event(InputEvent::MouseMove {
                    x: f64::NAN,
                    y: 0.0
                })
                .unwrap_err()
                .kind(),
            OsErrorKind::InvalidInput
        );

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
