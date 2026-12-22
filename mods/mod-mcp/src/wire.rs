use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::registry::ToolRisk;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolDefWire {
    pub name: String,
    pub description: String,
    #[serde(rename = "inputSchema")]
    pub input_schema: Value,
    pub risk: ToolRisk,
    pub schema_hash_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalChallenge {
    pub approval_id: String,
    pub tool_name: String,
    pub action_digest_hex: String,
    pub action_topic: String,
    pub lease_topic: Option<String>,
    pub expires_at_unix_s: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalInspect {
    pub approval_id: String,
    pub peer_id_hex: String,
    pub tool_name: String,
    pub schema_hash_hex: String,
    pub input_schema_jcs: String,
    pub jcs_args: String,
    pub expires_at_unix_s: u64,
    pub requested_lease_uses: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ApprovalDecision {
    ApproveAction {
        ticket_hex: String,
    },
    ApproveLease {
        ticket_hex: String,
        max_uses: u32,
        lease_exp_unix_s: u64,
    },
    Deny,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ApprovalPollState {
    Pending,
    Approved,
    Executing,
    Denied,
    Expired,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum McpRpcReq {
    ListTools,
    Call {
        name: String,
        #[serde(default)]
        arguments: Value,
        #[serde(default)]
        lease_id: Option<String>,
        #[serde(default)]
        requested_lease_uses: Option<u32>,
    },
    ExecuteApproved {
        approval_id: String,
    },
    PollApproval {
        approval_id: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum McpRpcRes {
    Tools {
        tools: Vec<ToolDefWire>,
    },
    Ok {
        result: Value,
        lease_id: Option<String>,
    },
    PendingApproval {
        challenge: ApprovalChallenge,
    },
    Poll {
        state: ApprovalPollState,
    },
    Err {
        message: String,
    },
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
