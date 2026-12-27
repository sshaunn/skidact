use std::collections::HashSet;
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

use crate::error::{OsError, PermissionKind};
use crate::input::linux_keys::{char_to_keysym, keycode_to_keysym, mouse_button_number};
use crate::input::{
    CursorPosition, ForegroundFocusConsent, ForegroundInputBackend, InputEvent, KeyCode,
    MouseButton, ScrollUnit, canonicalize_key, validate_coords,
};
use crate::platform::linux_x11::X11Pool;

struct PooledInput {
    conn: RustConnection,
    root: u32,
    min_keycode: u8,
    keysyms_per_keycode: usize,
    keysyms: Vec<u32>,
    held_keys: Mutex<HashSet<u8>>,
}

impl Drop for PooledInput {
    fn drop(&mut self) {
        if let Ok(mut held) = self.held_keys.lock() {
            for kc in held.drain() {
                let _ = xtest_send(&self.conn, KEY_RELEASE_EVENT, kc, 0, 0, 0);
            }
            let _ = self.conn.flush();
        }
    }
}

impl PooledInput {
    fn connect() -> Result<Self, OsError> {
        let (conn, _, root) = crate::platform::linux_x11::connect_x11_root()
            .map_err(|_| OsError::permission_denied(PermissionKind::InputPost))?;
        if !crate::platform::linux_x11::query_ext(&conn, b"XTEST") {
            return Err(OsError::unsupported_platform());
        }
        let setup = conn.setup();
        let min_keycode = setup.min_keycode;
        let count = setup
            .max_keycode
            .saturating_sub(min_keycode)
            .saturating_add(1);
        let map = conn
            .get_keyboard_mapping(min_keycode, count)
            .map_err(OsError::from_x11_conn)?
            .reply()
            .map_err(OsError::from_x11_reply)?;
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
            held_keys: Mutex::new(HashSet::new()),
        })
    }

    fn lookup_keycode(&self, keysym: u32) -> Result<(u8, bool), OsError> {
        lookup_keycode_in_map(
            self.min_keycode,
            self.keysyms_per_keycode,
            &self.keysyms,
            keysym,
        )
    }
}

fn lookup_keycode_in_map(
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

fn xtest_send(
    conn: &RustConnection,
    ty: u8,
    detail: u8,
    root: u32,
    x: i16,
    y: i16,
) -> Result<(), OsError> {
    conn.xtest_fake_input(ty, detail, CURRENT_TIME, root, x, y, 0)
        .map_err(OsError::from_x11_conn)?;
    Ok(())
}

struct ShiftGuard<'a> {
    conn: &'a RustConnection,
    keycode: u8,
    pressed: bool,
}

impl<'a> ShiftGuard<'a> {
    fn press(conn: &'a RustConnection, keycode: u8) -> Result<Self, OsError> {
        xtest_send(conn, KEY_PRESS_EVENT, keycode, 0, 0, 0)?;
        Ok(Self {
            conn,
            keycode,
            pressed: true,
        })
    }

    fn release(mut self) -> Result<(), OsError> {
        self.pressed = false;
        xtest_send(self.conn, KEY_RELEASE_EVENT, self.keycode, 0, 0, 0)
    }
}

impl Drop for ShiftGuard<'_> {
    fn drop(&mut self) {
        if self.pressed {
            let _ = xtest_send(self.conn, KEY_RELEASE_EVENT, self.keycode, 0, 0, 0);
            let _ = self.conn.flush();
        }
    }
}

#[derive(Clone)]
pub struct LinuxInputBackend {
    pool: Arc<X11Pool<PooledInput>>,
}

impl Default for LinuxInputBackend {
    fn default() -> Self {
        Self {
            pool: Arc::new(X11Pool::new(PooledInput::connect, "input connection")),
        }
    }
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

    fn send_mouse_btn(
        p: &PooledInput,
        btn: MouseButton,
        x: f64,
        y: f64,
        ev: u8,
    ) -> Result<(), OsError> {
        Self::send_motion(p, x, y)?;
        let b = mouse_button_number(btn)
            .ok_or_else(|| OsError::invalid_input("unsupported mouse button"))?;
        xtest_send(&p.conn, ev, b, 0, 0, 0)?;
        p.conn.flush().map_err(OsError::from_x11_conn)?;
        Ok(())
    }

    fn send_motion(pooled: &PooledInput, x: f64, y: f64) -> Result<(), OsError> {
        validate_coords(x, y)?;
        xtest_send(
            &pooled.conn,
            MOTION_NOTIFY_EVENT,
            0,
            pooled.root,
            coord_to_i16(x)?,
            coord_to_i16(y)?,
        )?;
        pooled.conn.flush().map_err(OsError::from_x11_conn)?;
        Ok(())
    }

    fn send_key(pooled: &PooledInput, key: KeyCode, down: bool) -> Result<(), OsError> {
        let keysym = keycode_to_keysym(canonicalize_key(key))
            .ok_or_else(|| OsError::invalid_input("unsupported KeyCode on X11"))?;
        let (kc, _) = pooled.lookup_keycode(keysym)?;
        let ev_type = if down {
            KEY_PRESS_EVENT
        } else {
            KEY_RELEASE_EVENT
        };
        xtest_send(&pooled.conn, ev_type, kc, 0, 0, 0)?;
        pooled.conn.flush().map_err(OsError::from_x11_conn)?;
        if let Ok(mut held) = pooled.held_keys.lock() {
            if down {
                held.insert(kc);
            } else {
                held.remove(&kc);
            }
        }
        Ok(())
    }

    fn send_type_text(pooled: &PooledInput, text: &str) -> Result<(), OsError> {
        let mut plan = Vec::with_capacity(text.chars().count());
        let mut shift_kc = None;
        for ch in text.chars() {
            let sym = char_to_keysym(ch).ok_or_else(|| {
                OsError::invalid_input(format!("unmappable character U+{:04X}", u32::from(ch)))
            })?;
            let (kc, need_shift) = pooled.lookup_keycode(sym)?;
            if need_shift && shift_kc.is_none() {
                shift_kc = Some(
                    pooled
                        .lookup_keycode(0xffe1)
                        .map(|(k, _)| k)
                        .map_err(|_| OsError::invalid_input("X11 Shift keycode unavailable"))?,
                );
            }
            plan.push((kc, need_shift));
        }

        for (kc, need_shift) in plan {
            let guard = if need_shift {
                let sk = shift_kc
                    .ok_or_else(|| OsError::invalid_input("X11 Shift keycode unavailable"))?;
                Some(ShiftGuard::press(&pooled.conn, sk)?)
            } else {
                None
            };
            xtest_send(&pooled.conn, KEY_PRESS_EVENT, kc, 0, 0, 0)?;
            xtest_send(&pooled.conn, KEY_RELEASE_EVENT, kc, 0, 0, 0)?;
            if let Some(g) = guard {
                g.release()?;
            }
        }
        pooled.conn.flush().map_err(OsError::from_x11_conn)?;
        Ok(())
    }

    fn send_scroll(p: &PooledInput, dx: i32, dy: i32, unit: ScrollUnit) -> Result<(), OsError> {
        let div = if matches!(unit, ScrollUnit::Pixel) {
            16
        } else {
            1
        };
        for (steps, pos, neg) in [(dy / div, 4u8, 5u8), (dx / div, 6u8, 7u8)] {
            let btn = if steps >= 0 { pos } else { neg };
            for _ in 0..steps.unsigned_abs().min(32) {
                xtest_send(&p.conn, BUTTON_PRESS_EVENT, btn, 0, 0, 0)?;
                xtest_send(&p.conn, BUTTON_RELEASE_EVENT, btn, 0, 0, 0)?;
            }
        }
        p.conn.flush().map_err(OsError::from_x11_conn)
    }
}

impl ForegroundInputBackend for LinuxInputBackend {
    fn is_permitted(&self) -> bool {
        self.pool.with_conn_once(|_| Ok(())).is_ok()
    }

    fn send_event(&self, event: InputEvent) -> Result<(), OsError> {
        self.pool.with_conn_once(|pooled| {
            match &event {
                InputEvent::KeyDown(k) => Self::send_key(pooled, *k, true),
                InputEvent::KeyUp(k) => Self::send_key(pooled, *k, false),
                InputEvent::MouseMove { x, y } => Self::send_motion(pooled, *x, *y),
                InputEvent::MouseMoveRelative { dx, dy } => {
                    let clamp_i16 = |d: i32| {
                        i16::try_from(d.clamp(i32::from(i16::MIN), i32::from(i16::MAX)))
                            .unwrap_or(0)
                    };
                    xtest_send(
                        &pooled.conn,
                        MOTION_NOTIFY_EVENT,
                        1,
                        0,
                        clamp_i16(*dx),
                        clamp_i16(*dy),
                    )?;
                    pooled.conn.flush().map_err(OsError::from_x11_conn)?;
                    Ok(())
                }
                InputEvent::MouseDown { button, x, y, .. } => {
                    Self::send_mouse_btn(pooled, *button, *x, *y, BUTTON_PRESS_EVENT)
                }
                InputEvent::MouseUp { button, x, y } => {
                    Self::send_mouse_btn(pooled, *button, *x, *y, BUTTON_RELEASE_EVENT)
                }
                InputEvent::Scroll { dx, dy, unit } => Self::send_scroll(pooled, *dx, *dy, *unit),
                InputEvent::TypeText(text) => Self::send_type_text(pooled, text),
            }
            .map_err(Into::into)
        })
    }

    fn cursor_position(&self) -> Result<CursorPosition, OsError> {
        self.pool.with_conn_once(|pooled| {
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

#[cfg(test)]
#[path = "linux_tests.rs"]
mod tests;
