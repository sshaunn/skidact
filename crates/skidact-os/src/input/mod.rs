mod hid;
#[cfg(target_os = "linux")]
pub(crate) mod linux;
#[cfg(target_os = "linux")]
mod linux_keys;
#[cfg(target_os = "macos")]
pub(crate) mod macos;
#[cfg(target_os = "macos")]
mod macos_keys;
mod types;

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use skidact_core::clock::{MonoClock, StdMonoClock};

use crate::error::{OsError, PermissionKind};

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub use crate::stub::StubInputBackend as NativeInputBackend;
#[cfg(target_os = "linux")]
pub use linux::LinuxInputBackend as NativeInputBackend;
#[cfg(target_os = "macos")]
pub use macos::MacOsInputBackend as NativeInputBackend;
pub use types::{
    CursorPosition, ForegroundFocusConsent, InputEvent, KeyCode, MouseButton, ScrollUnit,
    StuckReleaseReport,
};

pub const DEFAULT_STUCK_KEY_TIMEOUT_MS: u64 = 3_000;
pub const MIN_STUCK_KEY_TIMEOUT_MS: u64 = 100;
pub const MAX_STUCK_KEY_TIMEOUT_MS: u64 = 60_000;

/// Orthogonal 3-method foreground input backend.
pub trait ForegroundInputBackend: Send + Sync {
    fn is_permitted(&self) -> bool;
    fn send_event(&self, event: InputEvent) -> Result<(), OsError>;
    fn cursor_position(&self) -> Result<CursorPosition, OsError>;
}

impl<T: ForegroundInputBackend + ?Sized> ForegroundInputBackend for &T {
    fn is_permitted(&self) -> bool {
        (**self).is_permitted()
    }
    fn send_event(&self, event: InputEvent) -> Result<(), OsError> {
        (**self).send_event(event)
    }
    fn cursor_position(&self) -> Result<CursorPosition, OsError> {
        (**self).cursor_position()
    }
}

impl<T: ForegroundInputBackend + ?Sized> ForegroundInputBackend for Box<T> {
    fn is_permitted(&self) -> bool {
        (**self).is_permitted()
    }
    fn send_event(&self, event: InputEvent) -> Result<(), OsError> {
        (**self).send_event(event)
    }
    fn cursor_position(&self) -> Result<CursorPosition, OsError> {
        (**self).cursor_position()
    }
}

impl<T: ForegroundInputBackend + ?Sized> ForegroundInputBackend for Arc<T> {
    fn is_permitted(&self) -> bool {
        (**self).is_permitted()
    }
    fn send_event(&self, event: InputEvent) -> Result<(), OsError> {
        (**self).send_event(event)
    }
    fn cursor_position(&self) -> Result<CursorPosition, OsError> {
        (**self).cursor_position()
    }
}

pub(crate) fn validate_coords(x: f64, y: f64) -> Result<(), OsError> {
    if !x.is_finite() || !y.is_finite() {
        return Err(OsError::invalid_input("non-finite coordinates"));
    }
    Ok(())
}

pub(crate) fn canonicalize_key(key: KeyCode) -> KeyCode {
    match key {
        KeyCode::Raw(usage) => KeyCode::from_hid_usage(usage),
        other => other,
    }
}

pub struct InputSession<
    B: ForegroundInputBackend = Box<dyn ForegroundInputBackend>,
    C: MonoClock = StdMonoClock,
> {
    backend: B,
    clock: C,
    stuck_timeout_ms: u64,
    held_keys: HashMap<KeyCode, u64>,
    held_buttons: HashMap<MouseButton, u64>,
    last_pos: CursorPosition,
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

impl InputSession<Box<dyn ForegroundInputBackend>, StdMonoClock> {
    /// Opens a session using a type-erased backend, system monotonic clock, and default 3s watchdog.
    pub fn new(
        backend: impl ForegroundInputBackend + 'static,
        consent: ForegroundFocusConsent,
    ) -> Result<Self, OsError> {
        Self::open(
            Box::new(backend),
            StdMonoClock::new(),
            consent,
            DEFAULT_STUCK_KEY_TIMEOUT_MS,
        )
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
            return Err(OsError::permission_denied(PermissionKind::InputPost));
        }
        let last_pos = backend
            .cursor_position()
            .unwrap_or_else(|_| CursorPosition::new(0.0, 0.0));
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

    #[must_use]
    pub const fn stuck_timeout_ms(&self) -> u64 {
        self.stuck_timeout_ms
    }

    pub fn key_down(&mut self, key: KeyCode) -> Result<(), OsError> {
        let key = canonicalize_key(key);
        self.backend.send_event(InputEvent::KeyDown(key))?;
        self.held_keys.entry(key).or_insert(self.clock.now_ms());
        Ok(())
    }

    pub fn key_up(&mut self, key: KeyCode) -> Result<(), OsError> {
        let key = canonicalize_key(key);
        self.backend.send_event(InputEvent::KeyUp(key))?;
        self.held_keys.remove(&key);
        Ok(())
    }

    pub fn mouse_move(&mut self, x: f64, y: f64) -> Result<(), OsError> {
        validate_coords(x, y)?;
        self.backend.send_event(InputEvent::MouseMove { x, y })?;
        self.last_pos = CursorPosition::new(x, y);
        if !self.held_buttons.is_empty() {
            let now = self.clock.now_ms();
            for ts in self.held_buttons.values_mut() {
                *ts = now;
            }
        }
        Ok(())
    }

    pub fn mouse_move_relative(&mut self, dx: i32, dy: i32) -> Result<(), OsError> {
        self.backend
            .send_event(InputEvent::MouseMoveRelative { dx, dy })?;
        self.last_pos = self.backend.cursor_position().unwrap_or_else(|_| {
            CursorPosition::new(
                self.last_pos.x() + f64::from(dx),
                self.last_pos.y() + f64::from(dy),
            )
        });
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
        self.backend.send_event(InputEvent::MouseDown {
            button,
            x,
            y,
            click_count: click_count.max(1),
        })?;
        self.last_pos = CursorPosition::new(x, y);
        self.held_buttons
            .entry(button)
            .or_insert(self.clock.now_ms());
        Ok(())
    }

    pub fn mouse_up(&mut self, button: MouseButton, x: f64, y: f64) -> Result<(), OsError> {
        validate_coords(x, y)?;
        self.backend
            .send_event(InputEvent::MouseUp { button, x, y })?;
        self.last_pos = CursorPosition::new(x, y);
        self.held_buttons.remove(&button);
        Ok(())
    }

    pub fn scroll(&mut self, dx: i32, dy: i32) -> Result<(), OsError> {
        self.scroll_with_unit(dx, dy, ScrollUnit::Pixel)
    }

    pub fn scroll_with_unit(&mut self, dx: i32, dy: i32, unit: ScrollUnit) -> Result<(), OsError> {
        self.backend.send_event(InputEvent::Scroll { dx, dy, unit })
    }

    pub fn type_text(&mut self, text: &str) -> Result<(), OsError> {
        self.backend
            .send_event(InputEvent::TypeText(text.to_string()))
    }

    pub fn cursor_position(&self) -> Result<CursorPosition, OsError> {
        self.backend.cursor_position()
    }

    #[must_use]
    pub fn held_key_count(&self) -> usize {
        self.held_keys.len()
    }

    #[must_use]
    pub fn held_button_count(&self) -> usize {
        self.held_buttons.len()
    }

    pub fn sweep_stuck(&mut self) -> StuckReleaseReport {
        let now = self.clock.now_ms();
        let timeout = self.stuck_timeout_ms;

        let expired_keys: Vec<KeyCode> = self
            .held_keys
            .iter()
            .filter_map(|(k, &down_ms)| (now.saturating_sub(down_ms) >= timeout).then_some(*k))
            .collect();
        let mut released_keys = Vec::new();
        for k in expired_keys {
            if self.backend.send_event(InputEvent::KeyUp(k)).is_ok() {
                self.held_keys.remove(&k);
                released_keys.push(k);
            }
        }

        let pos = self.last_pos;
        let expired_buttons: Vec<MouseButton> = self
            .held_buttons
            .iter()
            .filter_map(|(b, &down_ms)| (now.saturating_sub(down_ms) >= timeout).then_some(*b))
            .collect();
        let mut released_buttons = Vec::new();
        for b in expired_buttons {
            if self
                .backend
                .send_event(InputEvent::MouseUp {
                    button: b,
                    x: pos.x(),
                    y: pos.y(),
                })
                .is_ok()
            {
                self.held_buttons.remove(&b);
                released_buttons.push(b);
            }
        }

        StuckReleaseReport::new(released_keys, released_buttons)
    }

    pub fn release_all(&mut self) {
        let keys: Vec<KeyCode> = self.held_keys.keys().copied().collect();
        for k in keys {
            let _ = self.backend.send_event(InputEvent::KeyUp(k));
        }
        self.held_keys.clear();

        let pos = self.last_pos;
        let buttons: Vec<MouseButton> = self.held_buttons.keys().copied().collect();
        for b in buttons {
            let _ = self.backend.send_event(InputEvent::MouseUp {
                button: b,
                x: pos.x(),
                y: pos.y(),
            });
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
