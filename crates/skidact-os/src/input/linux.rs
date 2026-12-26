use x11rb::CURRENT_TIME;
use x11rb::connection::Connection as _;
use x11rb::protocol::xproto::{
    BUTTON_PRESS_EVENT, BUTTON_RELEASE_EVENT, ConnectionExt as _, KEY_PRESS_EVENT,
    KEY_RELEASE_EVENT, MOTION_NOTIFY_EVENT,
};
use x11rb::protocol::xtest::ConnectionExt as _;
use x11rb::rust_connection::RustConnection;

use crate::error::{OsError, PermissionKind};
use crate::input::linux_keys::{char_to_keysym, keycode_to_keysym, mouse_button_number};
use crate::input::{
    CursorPosition, ForegroundFocusConsent, ForegroundInputBackend, InputEvent, KeyCode,
    ScrollUnit, canonicalize_key, validate_coords,
};

#[derive(Debug, Default, Clone)]
pub struct LinuxInputBackend;

impl LinuxInputBackend {
    #[must_use]
    pub fn new(_consent: &ForegroundFocusConsent) -> Self {
        Self
    }

    fn connect() -> Result<(RustConnection, u32), OsError> {
        let (conn, screen_num) = x11rb::connect(None)
            .map_err(|_| OsError::permission_denied(PermissionKind::InputPost))?;
        let root = conn
            .setup()
            .roots
            .get(screen_num)
            .ok_or_else(|| OsError::action_failed("missing x11 screen"))?
            .root;
        Ok((conn, root))
    }

    fn lookup_keycode(conn: &RustConnection, keysym: u32) -> Result<(u8, bool), OsError> {
        let setup = conn.setup();
        let min_kc = setup.min_keycode;
        let max_kc = setup.max_keycode;
        let count = max_kc.saturating_sub(min_kc).saturating_add(1);
        let map = conn.get_keyboard_mapping(min_kc, count)?.reply()?;
        let per_kc = usize::from(map.keysyms_per_keycode);
        if per_kc == 0 {
            return Err(OsError::action_failed("empty X11 keyboard mapping"));
        }
        let num_kcs = map.keysyms.len() / per_kc;
        for col in 0..per_kc.min(2) {
            for idx in 0..num_kcs {
                if let Some(&sym) = map.keysyms.get(idx * per_kc + col)
                    && sym == keysym
                {
                    let kc = min_kc.saturating_add(u8::try_from(idx).unwrap_or(0));
                    return Ok((kc, col == 1));
                }
            }
        }
        Err(OsError::invalid_input(format!(
            "unmapped X11 keysym 0x{keysym:x}"
        )))
    }

    fn send_motion(conn: &RustConnection, root: u32, x: f64, y: f64) -> Result<(), OsError> {
        validate_coords(x, y)?;
        let rx = coord_to_i16(x)?;
        let ry = coord_to_i16(y)?;
        conn.xtest_fake_input(MOTION_NOTIFY_EVENT, 0, CURRENT_TIME, root, rx, ry, 0)?;
        conn.flush()?;
        Ok(())
    }

    fn send_key(conn: &RustConnection, key: KeyCode, down: bool) -> Result<(), OsError> {
        let key = canonicalize_key(key);
        let keysym = keycode_to_keysym(key)
            .ok_or_else(|| OsError::invalid_input("unsupported KeyCode on X11"))?;
        let (kc, _) = Self::lookup_keycode(conn, keysym)?;
        let ev_type = if down {
            KEY_PRESS_EVENT
        } else {
            KEY_RELEASE_EVENT
        };
        conn.xtest_fake_input(ev_type, kc, CURRENT_TIME, 0, 0, 0, 0)?;
        conn.flush()?;
        Ok(())
    }

    fn send_type_text(conn: &RustConnection, text: &str) -> Result<(), OsError> {
        let shift_kc = Self::lookup_keycode(conn, 0xffe1).ok().map(|(k, _)| k);
        for ch in text.chars() {
            let Some(sym) = char_to_keysym(ch) else {
                continue;
            };
            let Ok((kc, need_shift)) = Self::lookup_keycode(conn, sym) else {
                continue;
            };
            if need_shift && let Some(sk) = shift_kc {
                conn.xtest_fake_input(KEY_PRESS_EVENT, sk, CURRENT_TIME, 0, 0, 0, 0)?;
            }
            conn.xtest_fake_input(KEY_PRESS_EVENT, kc, CURRENT_TIME, 0, 0, 0, 0)?;
            conn.xtest_fake_input(KEY_RELEASE_EVENT, kc, CURRENT_TIME, 0, 0, 0, 0)?;
            if need_shift && let Some(sk) = shift_kc {
                conn.xtest_fake_input(KEY_RELEASE_EVENT, sk, CURRENT_TIME, 0, 0, 0, 0)?;
            }
        }
        conn.flush()?;
        Ok(())
    }

    fn send_scroll(
        conn: &RustConnection,
        dx: i32,
        dy: i32,
        unit: ScrollUnit,
    ) -> Result<(), OsError> {
        let steps_y = match unit {
            ScrollUnit::Line => dy,
            ScrollUnit::Pixel => dy / 16,
        };
        let steps_x = match unit {
            ScrollUnit::Line => dx,
            ScrollUnit::Pixel => dx / 16,
        };
        let (btn_y, count_y) = if steps_y >= 0 {
            (4u8, steps_y.min(32))
        } else {
            (5u8, (-steps_y).min(32))
        };
        for _ in 0..count_y {
            conn.xtest_fake_input(BUTTON_PRESS_EVENT, btn_y, CURRENT_TIME, 0, 0, 0, 0)?;
            conn.xtest_fake_input(BUTTON_RELEASE_EVENT, btn_y, CURRENT_TIME, 0, 0, 0, 0)?;
        }
        let (btn_x, count_x) = if steps_x >= 0 {
            (7u8, steps_x.min(32))
        } else {
            (6u8, (-steps_x).min(32))
        };
        for _ in 0..count_x {
            conn.xtest_fake_input(BUTTON_PRESS_EVENT, btn_x, CURRENT_TIME, 0, 0, 0, 0)?;
            conn.xtest_fake_input(BUTTON_RELEASE_EVENT, btn_x, CURRENT_TIME, 0, 0, 0, 0)?;
        }
        conn.flush()?;
        Ok(())
    }
}

impl ForegroundInputBackend for LinuxInputBackend {
    fn is_permitted(&self) -> bool {
        Self::connect().is_ok()
    }

    fn send_event(&self, event: InputEvent) -> Result<(), OsError> {
        let (conn, root) = Self::connect()?;
        match event {
            InputEvent::KeyDown(k) => Self::send_key(&conn, k, true),
            InputEvent::KeyUp(k) => Self::send_key(&conn, k, false),
            InputEvent::MouseMove { x, y } => Self::send_motion(&conn, root, x, y),
            InputEvent::MouseMoveRelative { dx, dy } => {
                let rx =
                    i16::try_from(dx.clamp(i32::from(i16::MIN), i32::from(i16::MAX))).unwrap_or(0);
                let ry =
                    i16::try_from(dy.clamp(i32::from(i16::MIN), i32::from(i16::MAX))).unwrap_or(0);
                conn.xtest_fake_input(MOTION_NOTIFY_EVENT, 1, CURRENT_TIME, 0, rx, ry, 0)?;
                conn.flush()?;
                Ok(())
            }
            InputEvent::MouseDown {
                button,
                x,
                y,
                click_count,
            } => {
                Self::send_motion(&conn, root, x, y)?;
                let btn = mouse_button_number(button)
                    .ok_or_else(|| OsError::invalid_input("unsupported mouse button"))?;
                let clicks = click_count.clamp(1, 3);
                for i in 0..clicks {
                    conn.xtest_fake_input(BUTTON_PRESS_EVENT, btn, CURRENT_TIME, 0, 0, 0, 0)?;
                    if i + 1 < clicks {
                        conn.xtest_fake_input(BUTTON_RELEASE_EVENT, btn, CURRENT_TIME, 0, 0, 0, 0)?;
                    }
                }
                conn.flush()?;
                Ok(())
            }
            InputEvent::MouseUp { button, x, y } => {
                Self::send_motion(&conn, root, x, y)?;
                let btn = mouse_button_number(button)
                    .ok_or_else(|| OsError::invalid_input("unsupported mouse button"))?;
                conn.xtest_fake_input(BUTTON_RELEASE_EVENT, btn, CURRENT_TIME, 0, 0, 0, 0)?;
                conn.flush()?;
                Ok(())
            }
            InputEvent::Scroll { dx, dy, unit } => Self::send_scroll(&conn, dx, dy, unit),
            InputEvent::TypeText(text) => Self::send_type_text(&conn, &text),
        }
    }

    fn cursor_position(&self) -> Result<CursorPosition, OsError> {
        let (conn, root) = Self::connect()?;
        let reply = conn.query_pointer(root)?.reply()?;
        Ok(CursorPosition::new(
            f64::from(reply.root_x),
            f64::from(reply.root_y),
        ))
    }
}

fn coord_to_i16(v: f64) -> Result<i16, OsError> {
    if !v.is_finite() {
        return Err(OsError::invalid_input("non-finite coordinate"));
    }
    let rounded = v.round();
    if rounded < f64::from(i16::MIN) || rounded > f64::from(i16::MAX) {
        return Err(OsError::invalid_input("coordinate out of X11 range"));
    }
    Ok(rounded as i16)
}
