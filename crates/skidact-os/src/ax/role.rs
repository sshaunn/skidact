use core::fmt;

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

impl AxRole {
    /// Normalizes a macOS AX, Windows UIA, or Linux AT-SPI role name into a canonical [`AxRole`].
    #[must_use]
    pub fn from_platform_role(raw: &str) -> Self {
        match raw {
            "AXWindow" | "Window" | "frame" | "dialog" => Self::Window,
            "AXButton" | "Button" | "push-button" => Self::Button,
            "AXTextField" | "AXTextArea" | "Edit" | "Document" | "text" | "entry" => {
                Self::TextField
            }
            "AXCheckBox" | "CheckBox" | "check-box" => Self::CheckBox,
            "AXRadioButton" | "RadioButton" | "radio-button" => Self::RadioButton,
            "AXPopUpButton" | "AXComboBox" | "ComboBox" | "combo-box" => Self::ComboBox,
            "AXMenu" | "Menu" | "menu" => Self::Menu,
            "AXMenuItem" | "MenuItem" | "menu-item" => Self::MenuItem,
            "AXList" | "AXOutline" | "List" | "Tree" | "list" | "tree" => Self::List,
            "AXRow" | "ListItem" | "TreeItem" | "list-item" | "tree-item" => Self::ListItem,
            "AXTable" | "Table" | "table" => Self::Table,
            "AXCell" | "DataItem" | "table-cell" => Self::Cell,
            "AXTabGroup" | "Tab" | "page-tab-list" => Self::TabGroup,
            "AXTab" | "TabItem" | "page-tab" => Self::Tab,
            "AXLink" | "Hyperlink" | "link" => Self::Link,
            "AXStaticText" | "Text" | "label" => Self::StaticText,
            "AXImage" | "Image" | "image" => Self::Image,
            "AXGroup" | "Group" | "Pane" | "panel" => Self::Group,
            "AXScrollArea" | "ScrollBar" | "scroll-pane" => Self::ScrollArea,
            "AXToolbar" | "ToolBar" | "tool-bar" => Self::Toolbar,
            "AXSlider" | "Slider" | "slider" => Self::Slider,
            other => Self::Unknown(other.to_string()),
        }
    }

    #[must_use]
    pub fn as_canonical_str(&self) -> &str {
        match self {
            Self::Window => "window",
            Self::Button => "button",
            Self::TextField => "text_field",
            Self::CheckBox => "check_box",
            Self::RadioButton => "radio_button",
            Self::ComboBox => "combo_box",
            Self::Menu => "menu",
            Self::MenuItem => "menu_item",
            Self::List => "list",
            Self::ListItem => "list_item",
            Self::Table => "table",
            Self::Cell => "cell",
            Self::TabGroup => "tab_group",
            Self::Tab => "tab",
            Self::Link => "link",
            Self::StaticText => "static_text",
            Self::Image => "image",
            Self::Group => "group",
            Self::ScrollArea => "scroll_area",
            Self::Toolbar => "toolbar",
            Self::Slider => "slider",
            Self::Unknown(raw) => raw.as_str(),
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
        assert_eq!(AxRole::from_platform_role("Edit"), AxRole::TextField);
        assert_eq!(AxRole::Button.as_canonical_str(), "button");
        assert_eq!(
            AxRole::from_platform_role("AXCustom").as_canonical_str(),
            "AXCustom"
        );
        let h = ElementHandle::from("e1:n2");
        assert_eq!(h.as_str(), "e1:n2");
        assert_eq!(h.to_string(), "e1:n2");
    }
}
