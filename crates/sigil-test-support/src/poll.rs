//! Bounded waits.
//!
//! Every wait in a test must have a deadline. An unbounded loop that polls a
//! condition is the test-side twin of the busy-spin this crate exists to
//! catch.

use std::path::Path;
use std::time::{Duration, Instant};

const POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Poll `condition` until it returns `true` or `timeout` elapses.
///
/// The condition runs at least once. Returns the final result.
pub fn wait_until(timeout: Duration, mut condition: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if condition() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}

/// Block until `path` exists, panicking with `what` after `timeout`.
pub fn wait_for_path(path: impl AsRef<Path>, timeout: Duration, what: &str) {
    let path = path.as_ref();
    assert!(
        wait_until(timeout, || path.exists()),
        "{what}: {} did not appear within {timeout:?}",
        path.display()
    );
}

/// Async variant of [`wait_until`] that yields to the runtime between polls.
#[cfg(feature = "async")]
pub async fn wait_until_async(timeout: Duration, mut condition: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if condition() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

/// Async variant of [`wait_for_path`].
#[cfg(feature = "async")]
pub async fn wait_for_path_async(path: impl AsRef<Path>, timeout: Duration, what: &str) {
    let path = path.as_ref();
    assert!(
        wait_until_async(timeout, || path.exists()).await,
        "{what}: {} did not appear within {timeout:?}",
        path.display()
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn condition_runs_even_when_timeout_is_zero() {
        let mut ran = false;
        assert!(!wait_until(Duration::ZERO, || {
            ran = true;
            false
        }));
        assert!(ran);
    }
}
