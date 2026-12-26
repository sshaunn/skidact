use std::fmt;
use std::sync::{Arc, Mutex};

use x11rb::CURRENT_TIME;
use x11rb::connection::Connection as _;
use x11rb::protocol::xproto::{
    BUTTON_PRESS_EVENT, BUTTON_RELEASE_EVENT, ConnectionExt as _, KEY_PRESS_EVENT,
    KEY_RELEASE_EVENT, MOTION_NOTIFY_EVENT,
};
use x11rb::protocol::xtest::ConnectionExt as _;
use x11rb::rust_connection::RustConnection;

use crate::error::{OsError, OsErrorKind, PermissionKind};
use crate::input::linux_keys::{char_to_keysym, keycode_to_keysym, mouse_button_number};
use crate::input::{
    CursorPosition, ForegroundFocusConsent, ForegroundInputBackend, InputEvent, KeyCode,
    ScrollUnit, canonicalize_key, validate_coords,
};

struct PooledInput {
    conn: RustConnection,
    root: u32,
    min_keycode: u8,
    keysyms_per_keycode: usize,
    keysyms: Vec<u32>,
}

impl PooledInput {
    fn connect() -> Result<Self, OsError> {
        let (conn, screen_num) = x11rb::connect(None)
            .map_err(|_| OsError::permission_denied(PermissionKind::InputPost))?;
        let xtest = conn
            .query_extension(b"XTEST")
            .ok()
            .and_then(|c| c.reply().ok())
            .is_some_and(|r| r.present);
        if !xtest {
            return Err(OsError::unsupported_platform());
        }
        let setup = conn.setup();
        let root = setup
            .roots
            .get(screen_num)
            .ok_or_else(|| OsError::action_failed("missing x11 screen"))?
            .root;
        let min_keycode = setup.min_keycode;
        let count = setup
            .max_keycode
            .saturating_sub(min_keycode)
            .saturating_add(1);
        let map = conn.get_keyboard_mapping(min_keycode, count)?.reply()?;
        let keysyms_per_keycode = usize::from(map.keysyms_per_keycode);
        if keysyms_per_keycode == 0 {
            return Err(OsError::action_failed("empty X11 keyboard mapping"));
        }
        Ok(Self {
            conn,
            root,
            min_keycode,
            keysyms_per_keycode,
            keysyms: map.keysyms,
        })
    }

    fn lookup_keycode(&self, keysym: u32) -> Result<(u8, bool), OsError> {
        let num_kcs = self.keysyms.len() / self.keysyms_per_keycode;
        for col in 0..self.keysyms_per_keycode.min(2) {
            for idx in 0..num_kcs {
                if let Some(&sym) = self.keysyms.get(idx * self.keysyms_per_keycode + col)
                    && sym == keysym
                {
                    let kc = self
                        .min_keycode
                        .saturating_add(u8::try_from(idx).unwrap_or(0));
                    return Ok((kc, col == 1));
                }
            }
        }
        Err(OsError::invalid_input(format!(
            "unmapped X11 keysym 0x{keysym:x}"
        )))
    }
}

struct ShiftGuard<'a> {
    conn: &'a RustConnection,
    keycode: u8,
    pressed: bool,
}

impl<'a> ShiftGuard<'a> {
    fn press(conn: &'a RustConnection, keycode: u8) -> Result<Self, OsError> {
        conn.xtest_fake_input(KEY_PRESS_EVENT, keycode, CURRENT_TIME, 0, 0, 0, 0)?;
        Ok(Self {
            conn,
            keycode,
            pressed: true,
        })
    }

    fn release(mut self) -> Result<(), OsError> {
        self.pressed = false;
        self.conn
            .xtest_fake_input(KEY_RELEASE_EVENT, self.keycode, CURRENT_TIME, 0, 0, 0, 0)?;
        Ok(())
    }
}

impl Drop for ShiftGuard<'_> {
    fn drop(&mut self) {
        if self.pressed {
            let _ = self.conn.xtest_fake_input(
                KEY_RELEASE_EVENT,
                self.keycode,
                CURRENT_TIME,
                0,
                0,
                0,
                0,
            );
            let _ = self.conn.flush();
        }
    }
}

#[derive(Default, Clone)]
pub struct LinuxInputBackend {
    state: Arc<Mutex<Option<PooledInput>>>,
}

impl fmt::Debug for LinuxInputBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinuxInputBackend").finish_non_exhaustive()
    }
}

impl LinuxInputBackend {
    #[must_use]
    pub fn new(_consent: &ForegroundFocusConsent) -> Self {
        Self::default()
    }

    fn with_conn<T>(
        &self,
        mut f: impl FnMut(&PooledInput) -> Result<T, OsError>,
    ) -> Result<T, OsError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| OsError::action_failed("input connection lock poisoned"))?;
        if guard.is_none() {
            *guard = Some(PooledInput::connect()?);
        }
        if let Some(ref pooled) = *guard {
            match f(pooled) {
                Ok(v) => return Ok(v),
                Err(e) if e.kind() == OsErrorKind::ActionFailed => {
                    *guard = None;
                }
                Err(e) => return Err(e),
            }
        }
        let pooled = PooledInput::connect()?;
        let res = f(&pooled);
        *guard = Some(pooled);
        res
    }

    fn send_motion(pooled: &PooledInput, x: f64, y: f64) -> Result<(), OsError> {
        validate_coords(x, y)?;
        let rx = coord_to_i16(x)?;
        let ry = coord_to_i16(y)?;
        pooled.conn.xtest_fake_input(
            MOTION_NOTIFY_EVENT,
            0,
            CURRENT_TIME,
            pooled.root,
            rx,
            ry,
            0,
        )?;
        pooled.conn.flush()?;
        Ok(())
    }

    fn send_key(pooled: &PooledInput, key: KeyCode, down: bool) -> Result<(), OsError> {
        let key = canonicalize_key(key);
        let keysym = keycode_to_keysym(key)
            .ok_or_else(|| OsError::invalid_input("unsupported KeyCode on X11"))?;
        let (kc, _) = pooled.lookup_keycode(keysym)?;
        let ev_type = if down {
            KEY_PRESS_EVENT
        } else {
            KEY_RELEASE_EVENT
        };
        pooled
            .conn
            .xtest_fake_input(ev_type, kc, CURRENT_TIME, 0, 0, 0, 0)?;
        pooled.conn.flush()?;
        Ok(())
    }

    fn send_type_text(pooled: &PooledInput, text: &str) -> Result<(), OsError> {
        let shift_kc = pooled.lookup_keycode(0xffe1).ok().map(|(k, _)| k);
        for ch in text.chars() {
            let sym = char_to_keysym(ch).ok_or_else(|| {
                OsError::invalid_input(format!("unmappable character U+{:04X}", u32::from(ch)))
            })?;
            let (kc, need_shift) = pooled.lookup_keycode(sym)?;
            let guard = if need_shift {
                let sk = shift_kc
                    .ok_or_else(|| OsError::invalid_input("X11 Shift keycode unavailable"))?;
                Some(ShiftGuard::press(&pooled.conn, sk)?)
            } else {
                None
            };
            pooled
                .conn
                .xtest_fake_input(KEY_PRESS_EVENT, kc, CURRENT_TIME, 0, 0, 0, 0)?;
            pooled
                .conn
                .xtest_fake_input(KEY_RELEASE_EVENT, kc, CURRENT_TIME, 0, 0, 0, 0)?;
            if let Some(g) = guard {
                g.release()?;
            }
        }
        pooled.conn.flush()?;
        Ok(())
    }

    fn send_scroll_axis(
        conn: &RustConnection,
        steps: i32,
        pos_btn: u8,
        neg_btn: u8,
    ) -> Result<(), OsError> {
        let (btn, count) = if steps >= 0 {
            (pos_btn, steps.min(32))
        } else {
            (neg_btn, (-steps).min(32))
        };
        for _ in 0..count {
            conn.xtest_fake_input(BUTTON_PRESS_EVENT, btn, CURRENT_TIME, 0, 0, 0, 0)?;
            conn.xtest_fake_input(BUTTON_RELEASE_EVENT, btn, CURRENT_TIME, 0, 0, 0, 0)?;
        }
        Ok(())
    }

    fn send_scroll(
        pooled: &PooledInput,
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
        Self::send_scroll_axis(&pooled.conn, steps_y, 4, 5)?;
        Self::send_scroll_axis(&pooled.conn, steps_x, 6, 7)?;
        pooled.conn.flush()?;
        Ok(())
    }
}

impl ForegroundInputBackend for LinuxInputBackend {
    fn is_permitted(&self) -> bool {
        self.with_conn(|_| Ok(())).is_ok()
    }

    fn send_event(&self, event: InputEvent) -> Result<(), OsError> {
        self.with_conn(|pooled| match &event {
            InputEvent::KeyDown(k) => Self::send_key(pooled, *k, true),
            InputEvent::KeyUp(k) => Self::send_key(pooled, *k, false),
            InputEvent::MouseMove { x, y } => Self::send_motion(pooled, *x, *y),
            InputEvent::MouseMoveRelative { dx, dy } => {
                let rx = i16::try_from((*dx).clamp(i32::from(i16::MIN), i32::from(i16::MAX)))
                    .unwrap_or(0);
                let ry = i16::try_from((*dy).clamp(i32::from(i16::MIN), i32::from(i16::MAX)))
                    .unwrap_or(0);
                pooled
                    .conn
                    .xtest_fake_input(MOTION_NOTIFY_EVENT, 1, CURRENT_TIME, 0, rx, ry, 0)?;
                pooled.conn.flush()?;
                Ok(())
            }
            InputEvent::MouseDown {
                button,
                x,
                y,
                click_count: _,
            } => {
                Self::send_motion(pooled, *x, *y)?;
                let btn = mouse_button_number(*button)
                    .ok_or_else(|| OsError::invalid_input("unsupported mouse button"))?;
                pooled
                    .conn
                    .xtest_fake_input(BUTTON_PRESS_EVENT, btn, CURRENT_TIME, 0, 0, 0, 0)?;
                pooled.conn.flush()?;
                Ok(())
            }
            InputEvent::MouseUp { button, x, y } => {
                Self::send_motion(pooled, *x, *y)?;
                let btn = mouse_button_number(*button)
                    .ok_or_else(|| OsError::invalid_input("unsupported mouse button"))?;
                pooled.conn.xtest_fake_input(
                    BUTTON_RELEASE_EVENT,
                    btn,
                    CURRENT_TIME,
                    0,
                    0,
                    0,
                    0,
                )?;
                pooled.conn.flush()?;
                Ok(())
            }
            InputEvent::Scroll { dx, dy, unit } => Self::send_scroll(pooled, *dx, *dy, *unit),
            InputEvent::TypeText(text) => Self::send_type_text(pooled, text),
        })
    }

    fn cursor_position(&self) -> Result<CursorPosition, OsError> {
        self.with_conn(|pooled| {
            let reply = pooled.conn.query_pointer(pooled.root)?.reply()?;
            Ok(CursorPosition::new(
                f64::from(reply.root_x),
                f64::from(reply.root_y),
            ))
        })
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
