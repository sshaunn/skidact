use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use mod_mcp::{ApprovalChallenge, ApprovalNotifier};
use serde_json::json;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::sync::mpsc;

const MAX_QUEUE: usize = 16;
const HOOK_TIMEOUT: Duration = Duration::from_secs(5);

pub const SAFE_HOOK_ENV_VARS: [&str; 5] = ["PATH", "HOME", "USER", "TMPDIR", "LANG"];

/// Clears inherited environment variables and forwards only `SAFE_HOOK_ENV_VARS`
/// so external hooks (`sh`, `python3`, `lark-cli`, etc.) run without secret leakage.
pub fn apply_safe_hook_env(cmd: &mut Command) {
    cmd.env_clear();
    for var in SAFE_HOOK_ENV_VARS {
        if let Some(val) = std::env::var_os(var) {
            cmd.env(var, val);
        }
    }
}

pub fn format_opaque_payload(ch: &ApprovalChallenge) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "approval_id": ch.approval_id,
        "tool_name": ch.tool_name,
        "action_digest_hex": ch.action_digest_hex,
        "expires_at_unix_s": ch.expires_at_unix_s
    }))
    .unwrap_or_default()
}

/// Non-blocking external notification hook sending ONLY opaque challenge metadata
/// over stdin JSON (never raw arguments, never clickable approval URLs).
pub struct HookNotifier {
    tx: mpsc::Sender<ApprovalChallenge>,
}

impl HookNotifier {
    pub fn start(hook_exe: PathBuf) -> Result<Self, String> {
        if !hook_exe.is_file() {
            return Err(format!("notify-hook not found: {}", hook_exe.display()));
        }
        let (tx, mut rx) = mpsc::channel::<ApprovalChallenge>(MAX_QUEUE);
        tokio::spawn(async move {
            while let Some(ch) = rx.recv().await {
                let mut cmd = Command::new(&hook_exe);
                apply_safe_hook_env(&mut cmd);
                cmd.stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .kill_on_drop(true);
                let Ok(mut child) = cmd.spawn() else {
                    continue;
                };
                let _ = tokio::time::timeout(HOOK_TIMEOUT, async {
                    if let Some(mut stdin) = child.stdin.take() {
                        let payload = format_opaque_payload(&ch);
                        let _ = stdin.write_all(&payload).await;
                        let _ = stdin.shutdown().await;
                        drop(stdin);
                    }
                    let _ = child.wait().await;
                })
                .await;
            }
        });
        Ok(Self { tx })
    }
}

impl ApprovalNotifier for HookNotifier {
    fn notify(&self, challenge: &ApprovalChallenge) {
        let _ = self.tx.try_send(challenge.clone());
    }
}
