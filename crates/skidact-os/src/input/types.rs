use crate::CoordinateSpace;

/// Explicit opt-in token acknowledging that foreground input steals OS focus.
#[derive(Debug)]
pub struct ForegroundFocusConsent(());

impl ForegroundFocusConsent {
    #[must_use]
    pub fn acknowledge_focus_steal() -> Self {
        Self(())
    }
}

#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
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
    /// Unmapped USB HID Keyboard/Keypad Usage Page (`0x07`) code.
    Raw(u16),
}

#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum MouseButton {
    Left,
    Right,
    Middle,
    Back,
    Forward,
    Other(u32),
}

#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum ScrollUnit {
    #[default]
    Pixel,
    Line,
}

/// Screen cursor coordinates (`!Copy`).
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct CursorPosition {
    x: f64,
    y: f64,
    #[cfg_attr(feature = "serde", serde(default = "CoordinateSpace::virtual_logical"))]
    coordinate_space: CoordinateSpace,
}

impl CursorPosition {
    #[must_use]
    pub const fn new(x: f64, y: f64) -> Self {
        Self {
            x,
            y,
            coordinate_space: CoordinateSpace::virtual_logical(),
        }
    }

    #[must_use]
    pub fn with_coordinate_space(mut self, coordinate_space: CoordinateSpace) -> Self {
        self.coordinate_space = coordinate_space;
        self
    }

    #[must_use]
    pub const fn x(&self) -> f64 {
        self.x
    }

    #[must_use]
    pub const fn y(&self) -> f64 {
        self.y
    }

    #[must_use]
    pub const fn coordinate_space(&self) -> &CoordinateSpace {
        &self.coordinate_space
    }
}

/// Keys and mouse buttons released by [`crate::input::InputSession::sweep_stuck`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct StuckReleaseReport {
    keys: Vec<KeyCode>,
    buttons: Vec<MouseButton>,
}

impl StuckReleaseReport {
    #[must_use]
    pub const fn new(keys: Vec<KeyCode>, buttons: Vec<MouseButton>) -> Self {
        Self { keys, buttons }
    }

    #[must_use]
    pub fn keys(&self) -> &[KeyCode] {
        &self.keys
    }

    #[must_use]
    pub fn buttons(&self) -> &[MouseButton] {
        &self.buttons
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty() && self.buttons.is_empty()
    }
}

/// Cross-platform unified foreground input event.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum InputEvent {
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
