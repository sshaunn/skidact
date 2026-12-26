mod hid;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
mod macos_keys;
mod types;

use std::collections::HashMap;
use std::fmt;

use skidact_core::clock::MonoClock;

use crate::error::{OsError, PermissionKind};

#[cfg(not(target_os = "macos"))]
pub use crate::stub::StubInputBackend as NativeInputBackend;
#[cfg(target_os = "macos")]
pub use macos::{MacOsInputBackend, MacOsInputBackend as NativeInputBackend};
pub use types::{ForegroundFocusConsent, InputEvent, KeyCode, MouseButton, ScrollUnit};

pub const DEFAULT_STUCK_KEY_TIMEOUT_MS: u64 = 3_000;
pub const MIN_STUCK_KEY_TIMEOUT_MS: u64 = 100;
pub const MAX_STUCK_KEY_TIMEOUT_MS: u64 = 60_000;

pub trait ForegroundInputBackend: Send + Sync {
    fn is_permitted(&self) -> bool;
    fn key_down(&self, key: KeyCode) -> Result<(), OsError>;
    fn key_up(&self, key: KeyCode) -> Result<(), OsError>;
    fn mouse_move(&self, x: f64, y: f64) -> Result<(), OsError>;
    fn mouse_move_relative(&self, dx: i32, dy: i32) -> Result<(), OsError>;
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

pub(crate) fn validate_coords(x: f64, y: f64) -> Result<(), OsError> {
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
        let last_pos = backend.cursor_position().unwrap_or((0.0, 0.0));
        Ok(Self {
            backend,
            clock,
            stuck_timeout_ms: stuck_timeout_ms
                .clamp(MIN_STUCK_KEY_TIMEOUT_MS, MAX_STUCK_KEY_TIMEOUT_MS),
            held_keys: HashMap::new(),
            held_buttons: HashMap::new(),
            last_pos,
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

    pub fn mouse_move_relative(&mut self, dx: i32, dy: i32) -> Result<(), OsError> {
        self.backend.mouse_move_relative(dx, dy)?;
        self.last_pos = self.backend.cursor_position().unwrap_or((
            self.last_pos.0 + f64::from(dx),
            self.last_pos.1 + f64::from(dy),
        ));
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

    /// Dispatches one unified cross-platform [`InputEvent`] through the session's stuck-key and safety guards.
    pub fn send_event(&mut self, event: InputEvent) -> Result<(), OsError> {
        match event {
            InputEvent::KeyDown(k) => self.key_down(k),
            InputEvent::KeyUp(k) => self.key_up(k),
            InputEvent::MouseMove { x, y } => self.mouse_move(x, y),
            InputEvent::MouseMoveRelative { dx, dy } => self.mouse_move_relative(dx, dy),
            InputEvent::MouseDown {
                button,
                x,
                y,
                click_count,
            } => self.mouse_down_with_clicks(button, x, y, click_count),
            InputEvent::MouseUp { button, x, y } => self.mouse_up(button, x, y),
            InputEvent::Scroll { dx, dy, unit } => self.scroll_with_unit(dx, dy, unit),
            InputEvent::TypeText(text) => self.type_text(&text),
        }
    }
}

impl<B: ForegroundInputBackend, C: MonoClock> Drop for InputSession<B, C> {
    fn drop(&mut self) {
        self.release_all();
    }
}
