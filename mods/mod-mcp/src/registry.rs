use std::collections::BTreeMap;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use skidact_auth::NodeId;

use crate::jcs::{canonicalize_jcs, JcsError};
use crate::{BoxFuture, RESERVED_EXECUTE_TOOL};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolRisk {
    ReadOnly,
    Mutating,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolDef {
    pub name: String,
    pub description: String,
    #[serde(rename = "inputSchema")]
    pub input_schema: Value,
    pub risk: ToolRisk,
    pub schema_hash: [u8; 32],
    pub input_schema_jcs: String,
}

impl ToolDef {
    pub fn new(
        name: impl Into<String>,
        description: impl Into<String>,
        input_schema: Value,
        risk: ToolRisk,
    ) -> Result<Self, JcsError> {
        let input_schema_jcs = canonicalize_jcs(&input_schema)?;
        let hash = *blake3::hash(input_schema_jcs.as_bytes()).as_bytes();
        Ok(Self {
            name: name.into(),
            description: description.into(),
            input_schema,
            risk,
            schema_hash: hash,
            input_schema_jcs,
        })
    }
}

#[derive(Debug, Clone)]
pub struct ToolContext {
    pub origin: NodeId,
    pub approval_id: Option<String>,
    pub pre_state_hash: Option<[u8; 32]>,
    pub post_state_hash: Option<[u8; 32]>,
}

pub trait ToolHandler: Send + Sync + 'static {
    fn def(&self) -> &ToolDef;

    /// Validated BEFORE burning `FLAG_ONE_TIME` or decrementing a lease.
    fn check_preconditions<'a>(
        &'a self,
        _ctx: &'a mut ToolContext,
        _args: &'a Value,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }

    fn execute<'a>(
        &'a self,
        ctx: &'a mut ToolContext,
        args: Value,
    ) -> BoxFuture<'a, Result<Value, String>>;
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
