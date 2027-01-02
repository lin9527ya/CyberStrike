//! Process-wide event-wake notifier for the main poll loop.
//!
//! Any asynchronous producer (task completion, async BOF terminal state,
//! queued pivot output, queued relay request, or local P2P accept) can call
//! `notify()` to wake an idle sleep immediately instead of waiting for the
//! next heartbeat timer. `notify_one()` stores a permit when the main loop is
//! not currently parked, avoiding lost wakeups across the sleep/wake boundary.

use std::sync::{Arc, Mutex, OnceLock};

use tokio::sync::Notify;

static WAKE: OnceLock<Mutex<Option<Arc<Notify>>>> = OnceLock::new();

pub(crate) fn set_notify(notify: Arc<Notify>) {
    let cell = WAKE.get_or_init(|| Mutex::new(None));
    *cell.lock().unwrap() = Some(notify);
}

pub(crate) fn notify() {
    if let Some(cell) = WAKE.get() {
        let notify = {
            let guard = cell.lock().unwrap();
            guard.as_ref().cloned()
        };
        if let Some(notify) = notify {
            notify.notify_one();
        }
    }
}

#[cfg(test)]
pub(crate) fn test_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn notify_wakes_parked_waiter_and_stores_permit() {
        let _guard = test_lock().lock().unwrap();
        let notify = Arc::new(Notify::new());
        set_notify(notify.clone());
        // Stored permit when nobody is waiting yet.
        notify_signal();
        tokio::time::timeout(Duration::from_millis(200), notify.notified())
            .await
            .expect("stored wake permit should complete notified()");
        // Wake an active waiter.
        let n = notify.clone();
        let waiter = tokio::spawn(async move {
            tokio::time::timeout(Duration::from_millis(500), n.notified())
                .await
                .is_ok()
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        notify_signal();
        assert!(waiter.await.expect("join"));
    }

    fn notify_signal() {
        notify();
    }
}
