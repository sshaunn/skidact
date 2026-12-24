use serde::{Deserialize, Serialize};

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
