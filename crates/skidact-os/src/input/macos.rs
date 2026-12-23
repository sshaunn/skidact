#[cfg(target_os = "macos")]
mod imp {
    use cidre::cg;

    use crate::error::{OsError, PermissionKind};
    use crate::input::{ForegroundInputBackend, KeyCode, MouseButton};

    #[derive(Debug, Default, Clone, Copy)]
    pub struct MacOsInputBackend;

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
            (MouseButton::Middle, true) => {
                (cg::EventType::OHTER_MOUSE_DOWN, cg::MouseButton::Center)
            }
            (MouseButton::Middle, false) => {
                (cg::EventType::OHTER_MOUSE_UP, cg::MouseButton::Center)
            }
        }
    }

    fn ensure_permitted() -> Result<(), OsError> {
        if cg::event::access::post_preflight() {
            Ok(())
        } else {
            Err(OsError::PermissionDenied(PermissionKind::InputPost))
        }
    }

    impl ForegroundInputBackend for MacOsInputBackend {
        fn is_permitted(&self) -> bool {
            cg::event::access::post_preflight()
        }

        fn key_down(&self, key: KeyCode) -> Result<(), OsError> {
            ensure_permitted()?;
            let ev = cg::Event::keyboard(None, map_key(key), true)
                .ok_or_else(|| OsError::ActionFailed("create key_down event".into()))?;
            ev.post(cg::EventTapLocation::Hid);
            Ok(())
        }

        fn key_up(&self, key: KeyCode) -> Result<(), OsError> {
            ensure_permitted()?;
            let ev = cg::Event::keyboard(None, map_key(key), false)
                .ok_or_else(|| OsError::ActionFailed("create key_up event".into()))?;
            ev.post(cg::EventTapLocation::Hid);
            Ok(())
        }

        fn mouse_move(&self, x: f64, y: f64) -> Result<(), OsError> {
            ensure_permitted()?;
            let ev = cg::Event::mouse(
                None,
                cg::EventType::MOUSE_MOVED,
                cg::Point::new(x, y),
                cg::MouseButton::Left,
            )
            .ok_or_else(|| OsError::ActionFailed("create mouse_move event".into()))?;
            ev.post(cg::EventTapLocation::Hid);
            Ok(())
        }

        fn mouse_down(&self, button: MouseButton, x: f64, y: f64) -> Result<(), OsError> {
            ensure_permitted()?;
            let (ev_type, cg_btn) = map_mouse(button, true);
            let ev = cg::Event::mouse(None, ev_type, cg::Point::new(x, y), cg_btn)
                .ok_or_else(|| OsError::ActionFailed("create mouse_down event".into()))?;
            ev.post(cg::EventTapLocation::Hid);
            Ok(())
        }

        fn mouse_up(&self, button: MouseButton, x: f64, y: f64) -> Result<(), OsError> {
            ensure_permitted()?;
            let (ev_type, cg_btn) = map_mouse(button, false);
            let ev = cg::Event::mouse(None, ev_type, cg::Point::new(x, y), cg_btn)
                .ok_or_else(|| OsError::ActionFailed("create mouse_up event".into()))?;
            ev.post(cg::EventTapLocation::Hid);
            Ok(())
        }

        fn scroll(&self, dx: i32, dy: i32) -> Result<(), OsError> {
            ensure_permitted()?;
            let ev = cg::Event::wheel_2(None, cg::ScrollEventUnit::Pixel, dy, dx)
                .ok_or_else(|| OsError::ActionFailed("create scroll event".into()))?;
            ev.post(cg::EventTapLocation::Hid);
            Ok(())
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod imp {
    use crate::error::OsError;
    use crate::input::{ForegroundInputBackend, KeyCode, MouseButton};

    #[derive(Debug, Default, Clone, Copy)]
    pub struct MacOsInputBackend;

    impl ForegroundInputBackend for MacOsInputBackend {
        fn is_permitted(&self) -> bool {
            false
        }

        fn key_down(&self, _key: KeyCode) -> Result<(), OsError> {
            Err(OsError::UnsupportedPlatform)
        }

        fn key_up(&self, _key: KeyCode) -> Result<(), OsError> {
            Err(OsError::UnsupportedPlatform)
        }

        fn mouse_move(&self, _x: f64, _y: f64) -> Result<(), OsError> {
            Err(OsError::UnsupportedPlatform)
        }

        fn mouse_down(&self, _button: MouseButton, _x: f64, _y: f64) -> Result<(), OsError> {
            Err(OsError::UnsupportedPlatform)
        }

        fn mouse_up(&self, _button: MouseButton, _x: f64, _y: f64) -> Result<(), OsError> {
            Err(OsError::UnsupportedPlatform)
        }

        fn scroll(&self, _dx: i32, _dy: i32) -> Result<(), OsError> {
            Err(OsError::UnsupportedPlatform)
        }
    }
}

pub use imp::MacOsInputBackend;

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::imp::{map_key, map_mouse};
    use crate::input::{KeyCode, MouseButton};
    use cidre::cg;

    #[test]
    fn maps_all_key_codes_and_mouse_buttons() {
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
            KeyCode::Raw(0x7f),
        ];
        for k in keys {
            let _ = map_key(k);
        }
        assert_eq!(map_key(KeyCode::Raw(0x7f)), 0x7f);

        for btn in [MouseButton::Left, MouseButton::Right, MouseButton::Middle] {
            let (down_t, cg_b1) = map_mouse(btn, true);
            let (up_t, cg_b2) = map_mouse(btn, false);
            assert_eq!(cg_b1, cg_b2);
            assert_ne!(down_t, up_t);
            let _ = cg::EventType::MOUSE_MOVED;
        }
    }
}
