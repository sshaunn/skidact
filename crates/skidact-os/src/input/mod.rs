#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
mod macos_keys;

use std::collections::HashMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use skidact_core::clock::MonoClock;

use crate::error::{OsError, PermissionKind};

#[cfg(target_os = "macos")]
pub use macos::MacOsInputBackend;

pub const DEFAULT_STUCK_KEY_TIMEOUT_MS: u64 = 3_000;
pub const MIN_STUCK_KEY_TIMEOUT_MS: u64 = 100;
pub const MAX_STUCK_KEY_TIMEOUT_MS: u64 = 60_000;

/// Explicit opt-in token acknowledging that foreground input steals OS focus.
#[derive(Debug)]
pub struct ForegroundFocusConsent(());

impl ForegroundFocusConsent {
    pub fn acknowledge_focus_steal() -> Self {
        Self(())
    }
}

#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum KeyCode {
    A,
    B,
    C,
    D,
    E,
    F,
    G,
    H,
    I,
    J,
    K,
    L,
    M,
    N,
    O,
    P,
    Q,
    R,
    S,
    T,
    U,
    V,
    W,
    X,
    Y,
    Z,
    Num0,
    Num1,
    Num2,
    Num3,
    Num4,
    Num5,
    Num6,
    Num7,
    Num8,
    Num9,
    Return,
    Tab,
    Space,
    Escape,
    Backspace,
    Left,
    Right,
    Up,
    Down,
    Shift,
    RightShift,
    Control,
    RightControl,
    Alt,
    RightAlt,
    Meta,
    RightMeta,
    CapsLock,
    ForwardDelete,
    Home,
    End,
    PageUp,
    PageDown,
    F1,
    F2,
    F3,
    F4,
    F5,
    F6,
    F7,
    F8,
    F9,
    F10,
    F11,
    F12,
    Minus,
    Equal,
    LeftBracket,
    RightBracket,
    Backslash,
    Semicolon,
    Quote,
    Comma,
    Period,
    Slash,
    Grave,
    Raw(u16),
}

#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MouseButton {
    Left,
    Right,
    Middle,
    Back,
    Forward,
    Other(u32),
}

#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum ScrollUnit {
    #[default]
    Pixel,
    Line,
}

pub trait ForegroundInputBackend: Send + Sync {
    fn is_permitted(&self) -> bool;
    fn key_down(&self, key: KeyCode) -> Result<(), OsError>;
    fn key_up(&self, key: KeyCode) -> Result<(), OsError>;
    fn mouse_move(&self, x: f64, y: f64) -> Result<(), OsError>;
    fn mouse_down(&self, button: MouseButton, x: f64, y: f64) -> Result<(), OsError>;
    fn mouse_down_with_clicks(
        &self,
        button: MouseButton,
        x: f64,
        y: f64,
        click_count: u32,
    ) -> Result<(), OsError> {
        let _ = click_count;
        self.mouse_down(button, x, y)
    }
    fn mouse_up(&self, button: MouseButton, x: f64, y: f64) -> Result<(), OsError>;
    fn scroll(&self, dx: i32, dy: i32) -> Result<(), OsError>;
    fn scroll_with_unit(&self, dx: i32, dy: i32, unit: ScrollUnit) -> Result<(), OsError> {
        let _ = unit;
        self.scroll(dx, dy)
    }
    fn type_text(&self, text: &str) -> Result<(), OsError>;
    fn cursor_position(&self) -> Result<(f64, f64), OsError>;
}

fn validate_coords(x: f64, y: f64) -> Result<(), OsError> {
    if !x.is_finite() || !y.is_finite() {
        return Err(OsError::InvalidInput("non-finite coordinates".into()));
    }
    Ok(())
}

fn canonicalize_key(key: KeyCode) -> KeyCode {
    #[cfg(target_os = "macos")]
    {
        macos::canonicalize_key(key)
    }
    #[cfg(not(target_os = "macos"))]
    {
        key
    }
}

pub struct InputSession<B: ForegroundInputBackend, C: MonoClock> {
    backend: B,
    clock: C,
    stuck_timeout_ms: u64,
    held_keys: HashMap<KeyCode, u64>,
    held_buttons: HashMap<MouseButton, u64>,
    last_pos: (f64, f64),
}

impl<B: ForegroundInputBackend, C: MonoClock> fmt::Debug for InputSession<B, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InputSession")
            .field("stuck_timeout_ms", &self.stuck_timeout_ms)
            .field("held_key_count", &self.held_keys.len())
            .field("held_button_count", &self.held_buttons.len())
            .field("last_pos", &self.last_pos)
            .finish_non_exhaustive()
    }
}

impl<B: ForegroundInputBackend, C: MonoClock> InputSession<B, C> {
    pub fn open(
        backend: B,
        clock: C,
        _consent: ForegroundFocusConsent,
        stuck_timeout_ms: u64,
    ) -> Result<Self, OsError> {
        if !backend.is_permitted() {
            return Err(OsError::PermissionDenied(PermissionKind::InputPost));
        }
        Ok(Self {
            backend,
            clock,
            stuck_timeout_ms: stuck_timeout_ms
                .clamp(MIN_STUCK_KEY_TIMEOUT_MS, MAX_STUCK_KEY_TIMEOUT_MS),
            held_keys: HashMap::new(),
            held_buttons: HashMap::new(),
            last_pos: (0.0, 0.0),
        })
    }

    pub fn stuck_timeout_ms(&self) -> u64 {
        self.stuck_timeout_ms
    }

    pub fn key_down(&mut self, key: KeyCode) -> Result<(), OsError> {
        let key = canonicalize_key(key);
        self.backend.key_down(key)?;
        self.held_keys.entry(key).or_insert(self.clock.now_ms());
        Ok(())
    }

    pub fn key_up(&mut self, key: KeyCode) -> Result<(), OsError> {
        let key = canonicalize_key(key);
        self.backend.key_up(key)?;
        self.held_keys.remove(&key);
        Ok(())
    }

    pub fn mouse_move(&mut self, x: f64, y: f64) -> Result<(), OsError> {
        validate_coords(x, y)?;
        self.backend.mouse_move(x, y)?;
        self.last_pos = (x, y);
        if !self.held_buttons.is_empty() {
            let now = self.clock.now_ms();
            for ts in self.held_buttons.values_mut() {
                *ts = now;
            }
        }
        Ok(())
    }

    pub fn mouse_down(&mut self, button: MouseButton, x: f64, y: f64) -> Result<(), OsError> {
        self.mouse_down_with_clicks(button, x, y, 1)
    }

    pub fn mouse_down_with_clicks(
        &mut self,
        button: MouseButton,
        x: f64,
        y: f64,
        click_count: u32,
    ) -> Result<(), OsError> {
        validate_coords(x, y)?;
        self.backend
            .mouse_down_with_clicks(button, x, y, click_count.max(1))?;
        self.last_pos = (x, y);
        self.held_buttons
            .entry(button)
            .or_insert(self.clock.now_ms());
        Ok(())
    }

    pub fn mouse_up(&mut self, button: MouseButton, x: f64, y: f64) -> Result<(), OsError> {
        validate_coords(x, y)?;
        self.backend.mouse_up(button, x, y)?;
        self.last_pos = (x, y);
        self.held_buttons.remove(&button);
        Ok(())
    }

    pub fn scroll(&mut self, dx: i32, dy: i32) -> Result<(), OsError> {
        self.backend.scroll(dx, dy)
    }

    pub fn scroll_with_unit(&mut self, dx: i32, dy: i32, unit: ScrollUnit) -> Result<(), OsError> {
        self.backend.scroll_with_unit(dx, dy, unit)
    }

    pub fn type_text(&mut self, text: &str) -> Result<(), OsError> {
        self.backend.type_text(text)
    }

    pub fn cursor_position(&self) -> Result<(f64, f64), OsError> {
        self.backend.cursor_position()
    }

    pub fn held_key_count(&self) -> usize {
        self.held_keys.len()
    }

    pub fn held_button_count(&self) -> usize {
        self.held_buttons.len()
    }

    pub fn sweep_stuck(&mut self) -> (Vec<KeyCode>, Vec<MouseButton>) {
        let now = self.clock.now_ms();
        let timeout = self.stuck_timeout_ms;

        let expired_keys: Vec<KeyCode> = self
            .held_keys
            .iter()
            .filter_map(|(k, &down_ms)| {
                if now.saturating_sub(down_ms) >= timeout {
                    Some(*k)
                } else {
                    None
                }
            })
            .collect();
        let mut released_keys = Vec::new();
        for k in expired_keys {
            if self.backend.key_up(k).is_ok() {
                self.held_keys.remove(&k);
                released_keys.push(k);
            }
        }

        let (x, y) = self.last_pos;
        let expired_buttons: Vec<MouseButton> = self
            .held_buttons
            .iter()
            .filter_map(|(b, &down_ms)| {
                if now.saturating_sub(down_ms) >= timeout {
                    Some(*b)
                } else {
                    None
                }
            })
            .collect();
        let mut released_buttons = Vec::new();
        for b in expired_buttons {
            if self.backend.mouse_up(b, x, y).is_ok() {
                self.held_buttons.remove(&b);
                released_buttons.push(b);
            }
        }

        (released_keys, released_buttons)
    }

    pub fn release_all(&mut self) {
        let keys: Vec<KeyCode> = self.held_keys.keys().copied().collect();
        for k in keys {
            let _ = self.backend.key_up(k);
        }
        self.held_keys.clear();

        let (x, y) = self.last_pos;
        let buttons: Vec<MouseButton> = self.held_buttons.keys().copied().collect();
        for b in buttons {
            let _ = self.backend.mouse_up(b, x, y);
        }
        self.held_buttons.clear();
    }
}

impl<B: ForegroundInputBackend, C: MonoClock> Drop for InputSession<B, C> {
    fn drop(&mut self) {
        self.release_all();
    }
}
