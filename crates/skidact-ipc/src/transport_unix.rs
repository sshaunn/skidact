use std::fs::{self, Permissions};
use std::future::Future;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;

use skidact_auth::ensure_secure_dir;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::oneshot;

use crate::{serve_stream, BrokerState, IpcError};

const MAX_SUN_PATH: usize = 99;

/// Serves `state` on a `0600` Unix Domain Socket inside a verified `0700` directory.
pub async fn serve_unix<F>(
    dir: &Path,
    sock_path: &Path,
    state: Arc<BrokerState>,
    ready_tx: Option<oneshot::Sender<()>>,
    shutdown: F,
) -> Result<(), IpcError>
where
    F: Future<Output = ()>,
{
    if sock_path.as_os_str().len() > MAX_SUN_PATH {
        return Err(IpcError::SocketPathTooLong);
    }
    let dir_uid = ensure_secure_dir(dir)?;
    if let Ok(meta) = fs::symlink_metadata(sock_path) {
        if !meta.file_type().is_socket() {
            return Err(IpcError::Auth(skidact_auth::AuthError::InsecurePermissions));
        }
        if UnixStream::connect(sock_path).await.is_ok() {
            return Err(IpcError::Protocol("socket already active".into()));
        }
        fs::remove_file(sock_path)?;
    }
    let listener = UnixListener::bind(sock_path)?;
    fs::set_permissions(sock_path, Permissions::from_mode(0o600))?;
    if let Some(tx) = ready_tx {
        let _ = tx.send(());
    }
    let mut shutdown = std::pin::pin!(shutdown);
    while let Some(res) = std::future::poll_fn(|cx| {
        if shutdown.as_mut().poll(cx).is_ready() {
            return std::task::Poll::Ready(None);
        }
        listener.poll_accept(cx).map(Some)
    })
    .await
    {
        let (stream, _) = res?;
        let Ok(cred) = stream.peer_cred() else {
            continue;
        };
        if cred.uid() != dir_uid {
            continue;
        }
        let Ok(permit) = state.client_sem.clone().try_acquire_owned() else {
            continue;
        };
        let st = Arc::clone(&state);
        let (rx, tx) = stream.into_split();
        tokio::spawn(async move {
            let _ = serve_stream(st, rx, tx).await;
            drop(permit);
        });
    }
    let _ = fs::remove_file(sock_path);
    Ok(())
}
