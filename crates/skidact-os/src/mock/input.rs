use std::sync::{Arc, Mutex};

use crate::error::{OsError, PermissionKind};
use crate::input::{ForegroundInputBackend, KeyCode, MouseButton, ScrollUnit};

#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
pub enum RecordedInputEvent {
    KeyDown(KeyCode),
    KeyUp(KeyCode),
    MouseMove {
        x: f64,
        y: f64,
    },
    MouseMoveRelative {
        dx: i32,
        dy: i32,
    },
    MouseDown {
        button: MouseButton,
        x: f64,
        y: f64,
        click_count: u32,
    },
    MouseUp {
        button: MouseButton,
        x: f64,
        y: f64,
    },
    Scroll {
        dx: i32,
        dy: i32,
        unit: ScrollUnit,
    },
    TypeText(String),
}

#[derive(Debug)]
struct State {
    permitted: bool,
    fail_events: bool,
    events: Vec<RecordedInputEvent>,
}

#[derive(Debug, Clone)]
pub struct MockInputBackend {
    state: Arc<Mutex<State>>,
}

impl Default for MockInputBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl MockInputBackend {
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(State {
                permitted: true,
                fail_events: false,
                events: Vec::new(),
            })),
        }
    }

    pub fn set_permitted(&self, permitted: bool) {
        if let Ok(mut g) = self.state.lock() {
            g.permitted = permitted;
        }
    }

    pub fn set_fail_events(&self, fail: bool) {
        if let Ok(mut g) = self.state.lock() {
            g.fail_events = fail;
        }
    }

    pub fn events(&self) -> Vec<RecordedInputEvent> {
        self.state
            .lock()
            .map_or_else(|_| Vec::new(), |g| g.events.clone())
    }

    fn push(&self, ev: RecordedInputEvent) -> Result<(), OsError> {
        let mut g = self
            .state
            .lock()
            .map_err(|_| OsError::ActionFailed("mock input lock poisoned".into()))?;
        if !g.permitted {
            return Err(OsError::PermissionDenied(PermissionKind::InputPost));
        }
        if g.fail_events {
            return Err(OsError::ActionFailed("injected input fault".into()));
        }
        g.events.push(ev);
        Ok(())
    }
}

impl ForegroundInputBackend for MockInputBackend {
    fn is_permitted(&self) -> bool {
        self.state.lock().is_ok_and(|g| g.permitted)
    }

    fn key_down(&self, key: KeyCode) -> Result<(), OsError> {
        self.push(RecordedInputEvent::KeyDown(key))
    }

    fn key_up(&self, key: KeyCode) -> Result<(), OsError> {
        self.push(RecordedInputEvent::KeyUp(key))
    }

    fn mouse_move(&self, x: f64, y: f64) -> Result<(), OsError> {
        if !x.is_finite() || !y.is_finite() {
            return Err(OsError::InvalidInput("non-finite coordinates".into()));
        }
        self.push(RecordedInputEvent::MouseMove { x, y })
    }

    fn mouse_move_relative(&self, dx: i32, dy: i32) -> Result<(), OsError> {
        self.push(RecordedInputEvent::MouseMoveRelative { dx, dy })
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
        if !x.is_finite() || !y.is_finite() {
            return Err(OsError::InvalidInput("non-finite coordinates".into()));
        }
        self.push(RecordedInputEvent::MouseDown {
            button,
            x,
            y,
            click_count,
        })
    }

    fn mouse_up(&self, button: MouseButton, x: f64, y: f64) -> Result<(), OsError> {
        if !x.is_finite() || !y.is_finite() {
            return Err(OsError::InvalidInput("non-finite coordinates".into()));
        }
        self.push(RecordedInputEvent::MouseUp { button, x, y })
    }

    fn scroll(&self, dx: i32, dy: i32) -> Result<(), OsError> {
        self.scroll_with_unit(dx, dy, ScrollUnit::Pixel)
    }

    fn scroll_with_unit(&self, dx: i32, dy: i32, unit: ScrollUnit) -> Result<(), OsError> {
        self.push(RecordedInputEvent::Scroll { dx, dy, unit })
    }

    fn type_text(&self, text: &str) -> Result<(), OsError> {
        if text.contains('\0') || text.len() > 4096 {
            return Err(OsError::InvalidInput("invalid type_text".into()));
        }
        self.push(RecordedInputEvent::TypeText(text.to_string()))
    }

    fn cursor_position(&self) -> Result<(f64, f64), OsError> {
        let g = self
            .state
            .lock()
            .map_err(|_| OsError::ActionFailed("mock input lock poisoned".into()))?;
        let mut pos = (0.0, 0.0);
        for ev in &g.events {
            match *ev {
                RecordedInputEvent::MouseMove { x, y }
                | RecordedInputEvent::MouseDown { x, y, .. }
                | RecordedInputEvent::MouseUp { x, y, .. } => pos = (x, y),
                RecordedInputEvent::MouseMoveRelative { dx, dy } => {
                    pos = (pos.0 + f64::from(dx), pos.1 + f64::from(dy));
                }
                _ => {}
            }
        }
        Ok(pos)
    }
}
