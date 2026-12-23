use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolDefWire {
    pub name: String,
    pub description: String,
    #[serde(rename = "inputSchema")]
    pub input_schema: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalChallenge {
    pub approval_id: String,
    pub tool_name: String,
    pub action_digest_hex: String,
    pub expires_at_unix_s: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalInspect {
    pub approval_id: String,
    pub peer_id_hex: String,
    pub tool_name: String,
    pub schema_hash_hex: String,
    pub input_schema_canon: String,
    pub canon_args: String,
    pub expires_at_unix_s: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ApprovalDecision {
    Approve { ticket_hex: String },
    Deny,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum McpRpcReq {
    ListTools,
    Call {
        name: String,
        #[serde(default)]
        arguments: Value,
    },
    ExecuteApproved {
        approval_id: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum McpRpcRes {
    Tools { tools: Vec<ToolDefWire> },
    Ok { result: Value },
    PendingApproval { challenge: ApprovalChallenge },
    Err { message: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ApprovalRpcReq {
    ListPending,
    Inspect {
        approval_id: String,
    },
    SubmitDecision {
        approval_id: String,
        decision: ApprovalDecision,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ApprovalRpcRes {
    PendingList { items: Vec<ApprovalInspect> },
    Inspect { item: ApprovalInspect },
    DecisionAccepted,
    Err { message: String },
}
