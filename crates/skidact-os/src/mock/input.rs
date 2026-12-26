use std::sync::{Arc, Mutex, MutexGuard};

use crate::error::{OsError, PermissionKind};
use crate::input::{CursorPosition, ForegroundInputBackend, InputEvent, validate_coords};

pub type RecordedInputEvent = InputEvent;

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
    #[must_use]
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

    #[must_use]
    pub fn events(&self) -> Vec<RecordedInputEvent> {
        self.state
            .lock()
            .map_or_else(|_| Vec::new(), |g| g.events.clone())
    }

    fn lock(&self) -> Result<MutexGuard<'_, State>, OsError> {
        self.state
            .lock()
            .map_err(|_| OsError::action_failed("mock input lock poisoned"))
    }

    fn push(&self, ev: RecordedInputEvent) -> Result<(), OsError> {
        let mut g = self.lock()?;
        if !g.permitted {
            return Err(OsError::permission_denied(PermissionKind::InputPost));
        }
        if g.fail_events {
            return Err(OsError::action_failed("injected input fault"));
        }
        g.events.push(ev);
        Ok(())
    }
}

impl ForegroundInputBackend for MockInputBackend {
    fn is_permitted(&self) -> bool {
        self.state.lock().is_ok_and(|g| g.permitted)
    }

    fn send_event(&self, event: InputEvent) -> Result<(), OsError> {
        match &event {
            InputEvent::MouseMove { x, y }
            | InputEvent::MouseDown { x, y, .. }
            | InputEvent::MouseUp { x, y, .. } => validate_coords(*x, *y)?,
            InputEvent::TypeText(text) => {
                if text.contains('\0') || text.len() > 4096 {
                    return Err(OsError::invalid_input("invalid type_text"));
                }
            }
            InputEvent::KeyDown(_)
            | InputEvent::KeyUp(_)
            | InputEvent::MouseMoveRelative { .. }
            | InputEvent::Scroll { .. } => {}
        }
        self.push(event)
    }

    fn cursor_position(&self) -> Result<CursorPosition, OsError> {
        let g = self.lock()?;
        let mut pos = (0.0, 0.0);
        for ev in &g.events {
            match *ev {
                InputEvent::MouseMove { x, y }
                | InputEvent::MouseDown { x, y, .. }
                | InputEvent::MouseUp { x, y, .. } => pos = (x, y),
                InputEvent::MouseMoveRelative { dx, dy } => {
                    pos = (pos.0 + f64::from(dx), pos.1 + f64::from(dy));
                }
                _ => {}
            }
        }
        Ok(CursorPosition::new(pos.0, pos.1))
    }
}
