use core::fmt;
use std::borrow::Cow;

/// Cross-platform canonical accessibility role.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum AxRole {
    Window,
    Button,
    TextField,
    CheckBox,
    RadioButton,
    ComboBox,
    Menu,
    MenuItem,
    List,
    ListItem,
    Table,
    Cell,
    TabGroup,
    Tab,
    Link,
    StaticText,
    Image,
    Group,
    ScrollArea,
    Toolbar,
    Slider,
    Unknown(String),
}

impl Default for AxRole {
    fn default() -> Self {
        Self::Unknown(String::new())
    }
}

macro_rules! role_table {
    ($($variant:ident : $name:expr => [$($raw:expr),* $(,)?]),* $(,)?) => {
        &[$((AxRole::$variant, $name, &[$($raw),*])),*]
    };
}

const ROLE_TABLE: &[(AxRole, &str, &[&str])] = role_table! {
    Window: "window" => ["AXWindow", "Window", "frame", "dialog"],
    Button: "button" => ["AXButton", "Button", "button", "push-button"],
    TextField: "text_field" => ["AXTextField", "AXTextArea", "Edit", "Document", "text", "entry"],
    CheckBox: "check_box" => ["AXCheckBox", "CheckBox", "check-box"],
    RadioButton: "radio_button" => ["AXRadioButton", "RadioButton", "radio-button"],
    ComboBox: "combo_box" => ["AXPopUpButton", "AXComboBox", "ComboBox", "combo-box"],
    Menu: "menu" => ["AXMenu", "Menu", "menu"],
    MenuItem: "menu_item" => ["AXMenuItem", "MenuItem", "menu-item"],
    List: "list" => ["AXList", "AXOutline", "List", "Tree", "list", "tree"],
    ListItem: "list_item" => ["AXRow", "ListItem", "TreeItem", "list-item", "tree-item"],
    Table: "table" => ["AXTable", "Table", "table"],
    Cell: "cell" => ["AXCell", "DataItem", "table-cell"],
    TabGroup: "tab_group" => ["AXTabGroup", "Tab", "page-tab-list"],
    Tab: "tab" => ["AXTab", "TabItem", "page-tab"],
    Link: "link" => ["AXLink", "Hyperlink", "link"],
    StaticText: "static_text" => ["AXStaticText", "Text", "label"],
    Image: "image" => ["AXImage", "Image", "image"],
    Group: "group" => ["AXGroup", "Group", "Pane", "panel"],
    ScrollArea: "scroll_area" => ["AXScrollArea", "ScrollBar", "scroll-pane"],
    Toolbar: "toolbar" => ["AXToolbar", "ToolBar", "tool-bar"],
    Slider: "slider" => ["AXSlider", "Slider", "slider"],
};

impl AxRole {
    /// Normalizes a macOS AX, Windows UIA, or Linux AT-SPI role name into a canonical [`AxRole`].
    #[must_use]
    pub fn from_platform_role(raw: &str) -> Self {
        let normalized: Cow<'_, str> = if raw.contains(' ') {
            Cow::Owned(raw.replace(' ', "-"))
        } else {
            Cow::Borrowed(raw)
        };
        ROLE_TABLE
            .iter()
            .find(|(_, _, names)| names.contains(&normalized.as_ref()))
            .map_or_else(
                || Self::Unknown(raw.to_string()),
                |(role, _, _)| role.clone(),
            )
    }

    #[must_use]
    pub fn as_canonical_str(&self) -> &str {
        match self {
            Self::Unknown(raw) => raw.as_str(),
            _ => ROLE_TABLE
                .iter()
                .find_map(|(role, canon, _)| (role == self).then_some(*canon))
                .unwrap_or(""),
        }
    }
}

/// Opaque cross-platform element handle.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ElementHandle(String);

impl ElementHandle {
    #[must_use]
    pub fn new(raw: impl Into<String>) -> Self {
        Self(raw.into())
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ElementHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for ElementHandle {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl From<String> for ElementHandle {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for ElementHandle {
    fn from(value: &str) -> Self {
        Self(value.to_string())
    }
}
