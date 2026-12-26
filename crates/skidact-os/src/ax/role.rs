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

const ROLE_TABLE: &[(AxRole, &str, &[&str])] = &[
    (
        AxRole::Window,
        "window",
        &["AXWindow", "Window", "frame", "dialog"],
    ),
    (
        AxRole::Button,
        "button",
        &["AXButton", "Button", "push-button"],
    ),
    (
        AxRole::TextField,
        "text_field",
        &[
            "AXTextField",
            "AXTextArea",
            "Edit",
            "Document",
            "text",
            "entry",
        ],
    ),
    (
        AxRole::CheckBox,
        "check_box",
        &["AXCheckBox", "CheckBox", "check-box"],
    ),
    (
        AxRole::RadioButton,
        "radio_button",
        &["AXRadioButton", "RadioButton", "radio-button"],
    ),
    (
        AxRole::ComboBox,
        "combo_box",
        &["AXPopUpButton", "AXComboBox", "ComboBox", "combo-box"],
    ),
    (AxRole::Menu, "menu", &["AXMenu", "Menu", "menu"]),
    (
        AxRole::MenuItem,
        "menu_item",
        &["AXMenuItem", "MenuItem", "menu-item"],
    ),
    (
        AxRole::List,
        "list",
        &["AXList", "AXOutline", "List", "Tree", "list", "tree"],
    ),
    (
        AxRole::ListItem,
        "list_item",
        &["AXRow", "ListItem", "TreeItem", "list-item", "tree-item"],
    ),
    (AxRole::Table, "table", &["AXTable", "Table", "table"]),
    (AxRole::Cell, "cell", &["AXCell", "DataItem", "table-cell"]),
    (
        AxRole::TabGroup,
        "tab_group",
        &["AXTabGroup", "Tab", "page-tab-list"],
    ),
    (AxRole::Tab, "tab", &["AXTab", "TabItem", "page-tab"]),
    (AxRole::Link, "link", &["AXLink", "Hyperlink", "link"]),
    (
        AxRole::StaticText,
        "static_text",
        &["AXStaticText", "Text", "label"],
    ),
    (AxRole::Image, "image", &["AXImage", "Image", "image"]),
    (
        AxRole::Group,
        "group",
        &["AXGroup", "Group", "Pane", "panel"],
    ),
    (
        AxRole::ScrollArea,
        "scroll_area",
        &["AXScrollArea", "ScrollBar", "scroll-pane"],
    ),
    (
        AxRole::Toolbar,
        "toolbar",
        &["AXToolbar", "ToolBar", "tool-bar"],
    ),
    (AxRole::Slider, "slider", &["AXSlider", "Slider", "slider"]),
];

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ax_role_normalizes_cross_platform_names() {
        assert_eq!(AxRole::from_platform_role("AXButton"), AxRole::Button);
        assert_eq!(AxRole::from_platform_role("push-button"), AxRole::Button);
        assert_eq!(AxRole::from_platform_role("push button"), AxRole::Button);
        assert_eq!(AxRole::from_platform_role("check-box"), AxRole::CheckBox);
        assert_eq!(AxRole::from_platform_role("check box"), AxRole::CheckBox);
        assert_eq!(
            AxRole::from_platform_role("radio-button"),
            AxRole::RadioButton
        );
        assert_eq!(
            AxRole::from_platform_role("radio button"),
            AxRole::RadioButton
        );
        assert_eq!(AxRole::from_platform_role("combo box"), AxRole::ComboBox);
        assert_eq!(AxRole::from_platform_role("menu item"), AxRole::MenuItem);
        assert_eq!(AxRole::from_platform_role("list item"), AxRole::ListItem);
        assert_eq!(AxRole::from_platform_role("tree item"), AxRole::ListItem);
        assert_eq!(AxRole::from_platform_role("table cell"), AxRole::Cell);
        assert_eq!(
            AxRole::from_platform_role("page tab list"),
            AxRole::TabGroup
        );
        assert_eq!(AxRole::from_platform_role("page tab"), AxRole::Tab);
        assert_eq!(
            AxRole::from_platform_role("scroll pane"),
            AxRole::ScrollArea
        );
        assert_eq!(AxRole::from_platform_role("tool bar"), AxRole::Toolbar);
        assert_eq!(AxRole::from_platform_role("Edit"), AxRole::TextField);
        assert_eq!(AxRole::Button.as_canonical_str(), "button");
        assert_eq!(
            AxRole::from_platform_role("AXCustom").as_canonical_str(),
            "AXCustom"
        );
        assert_eq!(
            AxRole::from_platform_role("custom role").as_canonical_str(),
            "custom role"
        );
        let h = ElementHandle::from("e1:n2");
        assert_eq!(h.as_str(), "e1:n2");
        assert_eq!(h.to_string(), "e1:n2");
    }
}
