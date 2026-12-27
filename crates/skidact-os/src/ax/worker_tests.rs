use super::*;
use std::sync::atomic::AtomicUsize;

static PERFORM_COUNT: AtomicUsize = AtomicUsize::new(0);

struct CountingBackend;

impl AxBackend for CountingBackend {
    const CHECK_TRUST_ON_CALL: bool = false;
    fn is_trusted() -> bool {
        true
    }
    fn init(_: AxConfig, _: Arc<AtomicBool>) -> Self {
        Self
    }
    fn list_windows(&mut self, _: Option<u32>) -> Result<Vec<WindowInfo>, OsError> {
        Ok(Vec::new())
    }
    fn snapshot(
        &mut self,
        _: &WindowId,
        _: AxBounds,
        _: Option<&AxFilter>,
        _: &AtomicBool,
    ) -> Result<AxSnapshot, OsError> {
        Err(OsError::window_not_found())
    }
    fn snapshot_subtree(
        &mut self,
        _: &str,
        _: AxBounds,
        _: &AtomicBool,
    ) -> Result<AxSnapshot, OsError> {
        Err(OsError::stale_handle())
    }
    fn perform(&mut self, _: &str, _: AxAction) -> Result<(), OsError> {
        PERFORM_COUNT.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }
    fn focused_app_pid(&mut self) -> Result<Option<u32>, OsError> {
        Ok(None)
    }
}

fn send_perform(
    tx: &mpsc::SyncSender<QueuedCmd<CountingBackend>>,
    call_cancel: Arc<AtomicBool>,
) -> mpsc::Receiver<Result<(), OsError>> {
    let (reply, rx) = mpsc::sync_channel(1);
    tx.send(QueuedCmd {
        task: Box::new(move |b, _| {
            let _ = reply.send(b.perform("h", AxAction::Press));
        }),
        call_cancel,
    })
    .expect("send");
    rx
}

#[test]
fn worker_skips_timed_out_and_shutdown_queued_performs() {
    PERFORM_COUNT.store(0, Ordering::Release);
    let (tx, rx) = mpsc::sync_channel::<QueuedCmd<CountingBackend>>(8);
    let _r1 = send_perform(&tx, Arc::new(AtomicBool::new(true)));
    let r2 = send_perform(&tx, Arc::new(AtomicBool::new(false)));
    drop(tx);
    worker_loop::<CountingBackend>(rx, AxConfig::default(), Arc::new(AtomicBool::new(false)));
    assert_eq!(PERFORM_COUNT.load(Ordering::Acquire), 1);
    assert!(r2.try_recv().is_ok());

    PERFORM_COUNT.store(0, Ordering::Release);
    let (tx2, rx2) = mpsc::sync_channel::<QueuedCmd<CountingBackend>>(8);
    let _r3 = send_perform(&tx2, Arc::new(AtomicBool::new(false)));
    drop(tx2);
    worker_loop::<CountingBackend>(rx2, AxConfig::default(), Arc::new(AtomicBool::new(true)));
    assert_eq!(PERFORM_COUNT.load(Ordering::Acquire), 0);
}
