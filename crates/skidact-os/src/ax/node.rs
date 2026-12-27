use crate::ax::role::{AxActionKind, AxRole, ElementHandle};
use crate::ax::types::{AxValue, WindowBounds};
use crate::{CoordinateSpace, WindowId};

#[derive(Debug, Clone, PartialEq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct AxNode {
    handle: ElementHandle,
    role: AxRole,
    #[cfg_attr(
        feature = "serde",
        serde(skip_serializing_if = "Option::is_none", default)
    )]
    raw_role: Option<String>,
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    title: Option<String>,
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    value: Option<String>,
    #[cfg_attr(
        feature = "serde",
        serde(skip_serializing_if = "Option::is_none", default)
    )]
    typed_value: Option<AxValue>,
    #[cfg_attr(
        feature = "serde",
        serde(skip_serializing_if = "Option::is_none", default)
    )]
    bounds: Option<WindowBounds>,
    #[cfg_attr(
        feature = "serde",
        serde(skip_serializing_if = "Option::is_none", default)
    )]
    subrole: Option<String>,
    #[cfg_attr(
        feature = "serde",
        serde(skip_serializing_if = "Option::is_none", default)
    )]
    identifier: Option<String>,
    #[cfg_attr(
        feature = "serde",
        serde(skip_serializing_if = "Option::is_none", default)
    )]
    enabled: Option<bool>,
    #[cfg_attr(
        feature = "serde",
        serde(skip_serializing_if = "Option::is_none", default)
    )]
    selected: Option<bool>,
    #[cfg_attr(
        feature = "serde",
        serde(skip_serializing_if = "Option::is_none", default)
    )]
    placeholder: Option<String>,
    #[cfg_attr(
        feature = "serde",
        serde(skip_serializing_if = "Option::is_none", default)
    )]
    help: Option<String>,
    #[cfg_attr(
        feature = "serde",
        serde(skip_serializing_if = "Option::is_none", default)
    )]
    url: Option<String>,
    #[cfg_attr(
        feature = "serde",
        serde(skip_serializing_if = "Option::is_none", default)
    )]
    focused: Option<bool>,
    #[cfg_attr(
        feature = "serde",
        serde(skip_serializing_if = "Vec::is_empty", default)
    )]
    actions: Vec<AxActionKind>,
    #[cfg_attr(
        feature = "serde",
        serde(skip_serializing_if = "Vec::is_empty", default)
    )]
    children: Vec<AxNode>,
}

impl AxNode {
    #[must_use]
    pub fn new(handle: ElementHandle, role: AxRole) -> Self {
        Self {
            handle,
            role,
            ..Self::default()
        }
    }

    #[must_use]
    pub fn with_raw_role(mut self, raw_role: Option<String>) -> Self {
        self.raw_role = raw_role;
        self
    }

    #[must_use]
    pub fn with_title(mut self, title: Option<String>) -> Self {
        self.title = title;
        self
    }

    #[must_use]
    pub fn with_value(mut self, value: Option<String>) -> Self {
        self.value = value;
        self
    }

    #[must_use]
    pub fn with_typed_value(mut self, typed_value: Option<AxValue>) -> Self {
        self.typed_value = typed_value;
        self
    }

    #[must_use]
    pub const fn with_bounds(mut self, bounds: Option<WindowBounds>) -> Self {
        self.bounds = bounds;
        self
    }

    #[must_use]
    pub fn with_subrole(mut self, subrole: Option<String>) -> Self {
        self.subrole = subrole;
        self
    }

    #[must_use]
    pub fn with_identifier(mut self, identifier: Option<String>) -> Self {
        self.identifier = identifier;
        self
    }

    #[must_use]
    pub const fn with_enabled(mut self, enabled: Option<bool>) -> Self {
        self.enabled = enabled;
        self
    }

    #[must_use]
    pub const fn with_selected(mut self, selected: Option<bool>) -> Self {
        self.selected = selected;
        self
    }

    #[must_use]
    pub fn with_placeholder(mut self, placeholder: Option<String>) -> Self {
        self.placeholder = placeholder;
        self
    }

    #[must_use]
    pub fn with_help(mut self, help: Option<String>) -> Self {
        self.help = help;
        self
    }

    #[must_use]
    pub fn with_url(mut self, url: Option<String>) -> Self {
        self.url = url;
        self
    }

    #[must_use]
    pub const fn with_focused(mut self, focused: Option<bool>) -> Self {
        self.focused = focused;
        self
    }

    #[must_use]
    pub fn with_actions(mut self, actions: Vec<AxActionKind>) -> Self {
        self.actions = actions;
        self
    }

    #[must_use]
    pub fn with_children(mut self, children: Vec<AxNode>) -> Self {
        self.children = children;
        self
    }

    #[must_use]
    pub const fn handle(&self) -> &ElementHandle {
        &self.handle
    }

    #[must_use]
    pub const fn role(&self) -> &AxRole {
        &self.role
    }

    #[must_use]
    pub fn raw_role(&self) -> Option<&str> {
        self.raw_role.as_deref()
    }

    #[must_use]
    pub fn title(&self) -> Option<&str> {
        self.title.as_deref()
    }

    #[must_use]
    pub fn value(&self) -> Option<&str> {
        self.value.as_deref()
    }

    #[must_use]
    pub const fn typed_value(&self) -> Option<&AxValue> {
        self.typed_value.as_ref()
    }

    #[must_use]
    pub const fn bounds(&self) -> Option<WindowBounds> {
        self.bounds
    }

    #[must_use]
    pub fn subrole(&self) -> Option<&str> {
        self.subrole.as_deref()
    }

    #[must_use]
    pub fn identifier(&self) -> Option<&str> {
        self.identifier.as_deref()
    }

    #[must_use]
    pub const fn enabled(&self) -> Option<bool> {
        self.enabled
    }

    #[must_use]
    pub const fn selected(&self) -> Option<bool> {
        self.selected
    }

    #[must_use]
    pub fn placeholder(&self) -> Option<&str> {
        self.placeholder.as_deref()
    }

    #[must_use]
    pub fn help(&self) -> Option<&str> {
        self.help.as_deref()
    }

    #[must_use]
    pub fn url(&self) -> Option<&str> {
        self.url.as_deref()
    }

    #[must_use]
    pub const fn focused(&self) -> Option<bool> {
        self.focused
    }

    #[must_use]
    pub fn actions(&self) -> &[AxActionKind] {
        &self.actions
    }

    #[must_use]
    pub fn children(&self) -> &[AxNode] {
        &self.children
    }
}

#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct AxSnapshot {
    window: WindowId,
    epoch: u64,
    truncated: bool,
    root: AxNode,
    #[cfg_attr(feature = "serde", serde(default = "CoordinateSpace::virtual_logical"))]
    coordinate_space: CoordinateSpace,
}

impl AxSnapshot {
    #[must_use]
    pub const fn new(window: WindowId, epoch: u64, truncated: bool, root: AxNode) -> Self {
        Self {
            window,
            epoch,
            truncated,
            root,
            coordinate_space: CoordinateSpace::virtual_logical(),
        }
    }

    #[must_use]
    pub fn with_coordinate_space(mut self, coordinate_space: CoordinateSpace) -> Self {
        self.coordinate_space = coordinate_space;
        self
    }

    #[must_use]
    pub const fn window(&self) -> &WindowId {
        &self.window
    }

    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    #[must_use]
    pub const fn truncated(&self) -> bool {
        self.truncated
    }

    #[must_use]
    pub const fn root(&self) -> &AxNode {
        &self.root
    }

    #[must_use]
    pub const fn coordinate_space(&self) -> &CoordinateSpace {
        &self.coordinate_space
    }

    #[must_use]
    pub fn into_root(self) -> AxNode {
        self.root
    }
}
