use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct McpToolDef {
    pub name: String,
    pub description: String,
    #[serde(rename = "inputSchema")]
    pub input_schema: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum McpBusReq {
    ListTools,
    Call {
        name: String,
        #[serde(default)]
        arguments: Value,
        #[serde(default)]
        ticket_hex: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum McpBusRes {
    Tools { tools: Vec<McpToolDef> },
    Ok { result: Value },
    Err { message: String },
}
