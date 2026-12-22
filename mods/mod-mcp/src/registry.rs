use std::collections::BTreeMap;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use skidact_auth::NodeId;

use crate::jcs::{canonicalize_jcs, schema_hash, JcsError};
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
        let hash = schema_hash(&input_schema)?;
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

pub trait ToolMiddleware: Send + Sync + 'static {
    fn before_execute(&self, _ctx: &ToolContext, _tool: &str, _args: &Value) -> Result<(), String> {
        Ok(())
    }
    fn after_execute(&self, _ctx: &ToolContext, _tool: &str, _out: &mut Value) {}
}

/// Best-effort DLP hygiene scrubber for tool outputs (NOT a security boundary).
#[derive(Debug, Default)]
pub struct DlpRedactor;

impl DlpRedactor {
    pub fn redact_str(s: &str) -> String {
        if s.contains("-----BEGIN ") && s.contains("PRIVATE KEY-----") {
            return "[REDACTED_PRIVATE_KEY]".to_string();
        }
        let mut out = s.to_string();
        for prefix in ["sk-", "ghp_", "AKIA"] {
            if out.contains(prefix) {
                out = redact_prefixed(&out, prefix);
            }
        }
        if out.contains("eyJ") && out.matches('.').count() >= 2 {
            out = redact_jwt(&out);
        }
        out
    }

    fn redact_value(v: &mut Value) {
        match v {
            Value::String(s) => *s = Self::redact_str(s),
            Value::Array(arr) => {
                for item in arr {
                    Self::redact_value(item);
                }
            }
            Value::Object(map) => {
                for val in map.values_mut() {
                    Self::redact_value(val);
                }
            }
            _ => {}
        }
    }
}

fn redact_prefixed(s: &str, prefix: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(idx) = rest.find(prefix) {
        out.push_str(rest.get(..idx).unwrap_or_default());
        let tail = rest.get(idx + prefix.len()..).unwrap_or_default();
        let tok_len = tail
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
            .count();
        if tok_len >= 12 {
            out.push_str("[REDACTED_TOKEN]");
            rest = tail.get(tok_len..).unwrap_or_default();
        } else {
            out.push_str(prefix);
            rest = tail;
        }
    }
    out.push_str(rest);
    out
}

fn redact_jwt(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(idx) = rest.find("eyJ") {
        out.push_str(rest.get(..idx).unwrap_or_default());
        let tail = rest.get(idx..).unwrap_or_default();
        let tok_len = tail
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            .count();
        let candidate = tail.get(..tok_len).unwrap_or_default();
        if tok_len >= 24 && candidate.matches('.').count() == 2 {
            out.push_str("[REDACTED_JWT]");
            rest = tail.get(tok_len..).unwrap_or_default();
        } else {
            out.push_str("eyJ");
            rest = tail.get(3..).unwrap_or_default();
        }
    }
    out.push_str(rest);
    out
}

impl ToolMiddleware for DlpRedactor {
    fn after_execute(&self, _ctx: &ToolContext, _tool: &str, out: &mut Value) {
        Self::redact_value(out);
    }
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
        if name.is_empty() || name == RESERVED_EXECUTE_TOOL {
            return Err("reserved or empty tool name".into());
        }
        if self.handlers.contains_key(name) {
            return Err(format!("duplicate tool: {name}"));
        }
        self.handlers.insert(name.clone(), handler);
        Ok(())
    }

    pub fn get(&self, name: &str) -> Option<&Arc<dyn ToolHandler>> {
        self.handlers.get(name)
    }

    pub fn defs(&self) -> Vec<ToolDef> {
        self.handlers.values().map(|h| h.def().clone()).collect()
    }
}
