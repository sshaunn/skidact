use std::time::Duration;

use mod_mcp::{ApprovalChallenge, ApprovalNotifier};
use reqwest::redirect::Policy;
use reqwest::Url;
use serde_json::json;
use tokio::sync::mpsc;

const MAX_QUEUE: usize = 16;
const HTTP_TIMEOUT: Duration = Duration::from_secs(3);

#[allow(
    deprecated,
    reason = "ring provider matches iroh Cargo.lock without aws-lc-sys"
)]
pub fn init_tls_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Non-blocking Feishu/Lark webhook notifier sending ONLY opaque `req_id` metadata
/// (never raw arguments, never clickable approval URLs, SSRF-hardened host allowlist).
pub struct FeishuWebhookNotifier {
    tx: mpsc::Sender<ApprovalChallenge>,
}

impl FeishuWebhookNotifier {
    pub fn start(webhook_url: &str) -> Result<Self, String> {
        validate_feishu_url(webhook_url, false)?;
        Self::start_inner(webhook_url.to_string())
    }

    /// Test-only constructor allowing local `http://127.0.0.1` mock server URLs.
    pub fn start_with_local_mock(webhook_url: &str) -> Result<Self, String> {
        validate_feishu_url(webhook_url, true)?;
        Self::start_inner(webhook_url.to_string())
    }

    fn start_inner(url: String) -> Result<Self, String> {
        let client = reqwest::Client::builder()
            .redirect(Policy::none())
            .timeout(HTTP_TIMEOUT)
            .build()
            .map_err(|e| format!("http client: {e}"))?;
        let (tx, mut rx) = mpsc::channel::<ApprovalChallenge>(MAX_QUEUE);
        tokio::spawn(async move {
            while let Some(ch) = rx.recv().await {
                let body = format_opaque_payload(&ch);
                let _ = client
                    .post(&url)
                    .header("content-type", "application/json")
                    .body(body)
                    .send()
                    .await;
            }
        });
        Ok(Self { tx })
    }
}

impl ApprovalNotifier for FeishuWebhookNotifier {
    fn notify(&self, challenge: &ApprovalChallenge) {
        let _ = self.tx.try_send(challenge.clone());
    }
}

pub fn format_opaque_payload(ch: &ApprovalChallenge) -> Vec<u8> {
    let text = format!(
        "skidact approval required: req_id={} tool={} expires={}",
        ch.approval_id, ch.tool_name, ch.expires_at_unix_s
    );
    serde_json::to_vec(&json!({
        "msg_type": "text",
        "content": { "text": text }
    }))
    .unwrap_or_default()
}

pub fn validate_feishu_url(raw: &str, allow_local_mock: bool) -> Result<(), String> {
    let url = Url::parse(raw).map_err(|_| "invalid webhook url".to_string())?;
    let host = url.host_str().ok_or("missing webhook host")?;
    if allow_local_mock && url.scheme() == "http" && (host == "127.0.0.1" || host == "localhost") {
        return Ok(());
    }
    if url.scheme() != "https" {
        return Err("webhook url must use https".into());
    }
    let lower = host.to_ascii_lowercase();
    if lower != "open.feishu.cn" && lower != "open.larksuite.com" {
        return Err(format!("webhook host {lower} not in Feishu/Lark allowlist"));
    }
    Ok(())
}
