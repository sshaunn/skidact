use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::Value;

use crate::{BoxFuture, RESERVED_EXECUTE_TOOL};
use skidact_core::canonical::{canonicalize_json_str, schema_hash};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolRisk {
    ReadOnly,
    Mutating,
}

#[derive(Debug, Clone)]
pub struct ToolDef {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
    pub risk: ToolRisk,
    pub schema_hash: [u8; 32],
    pub input_schema_canon: String,
}

impl ToolDef {
    pub fn new(
        name: impl Into<String>,
        description: impl Into<String>,
        input_schema: Value,
        risk: ToolRisk,
    ) -> Result<Self, String> {
        let raw_schema =
            serde_json::to_string(&input_schema).map_err(|e| format!("invalid json: {e}"))?;
        let input_schema_canon = canonicalize_json_str(&raw_schema).map_err(|e| e.to_string())?;
        let hash = schema_hash(&input_schema_canon).map_err(|e| e.to_string())?;
        Ok(Self {
            name: name.into(),
            description: description.into(),
            input_schema,
            risk,
            schema_hash: hash,
            input_schema_canon,
        })
    }
}

pub trait ToolHandler: Send + Sync + 'static {
    fn def(&self) -> &ToolDef;

    /// Validated BEFORE burning `FLAG_ONE_TIME`.
    fn check_preconditions<'a>(&'a self, _args: &'a Value) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }

    fn execute<'a>(&'a self, args: Value) -> BoxFuture<'a, Result<Value, String>>;
}

#[derive(Default)]
pub struct ToolRegistry {
    handlers: BTreeMap<String, Arc<dyn ToolHandler>>,
}

impl ToolRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, handler: Arc<dyn ToolHandler>) -> Result<(), String> {
        let name = &handler.def().name;
        if name.is_empty() || name == RESERVED_EXECUTE_TOOL || self.handlers.contains_key(name) {
            return Err(format!("invalid or duplicate tool name: {name}"));
        }
        self.handlers.insert(name.clone(), handler);
        Ok(())
    }

    pub fn get(&self, name: &str) -> Option<&Arc<dyn ToolHandler>> {
        self.handlers.get(name)
    }

    pub fn defs(&self) -> impl Iterator<Item = &ToolDef> {
        self.handlers.values().map(|h| h.def())
    }
}
