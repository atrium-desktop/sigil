//! Interactive unlock: a locked `GetApplicationSecret` parks the caller while
//! a prompter runs. These tests pin both the *outcome* and the *cost* of that
//! wait: a parked caller must not burn CPU (postmortem 2026-11-27, where the
//! peer-disconnect watcher spun at 100% and starved the runtime).

use std::time::Duration;

use sigil_client::ClientError;
use sigil_test_support::{cpu::ThreadRegistry, poll::wait_until_async};
use sigil_tests::{begin, server::TestServer, TEST_PASSWORD};

const NS: &str = "org.example.integration";

/// Generous: an idle wait is ~0%; the regression was ~100% of a core.
const IDLE_LIMIT: f64 = 0.30;

/// Meters only this test's runtime (its workers, blocking pool, and the
/// `block_on` thread), where the server and the parked caller both run, so
/// tests running concurrently in the same process are never charged to it.
#[test]
fn parked_caller_is_idle_and_receives_secret_after_external_unlock() {
    let threads = ThreadRegistry::new();
    threads.register_current();
    let hook = threads.clone();
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .on_thread_start(move || hook.register_current())
        .build()
        .expect("test runtime")
        .block_on(parked_caller_scenario(threads));
}

async fn parked_caller_scenario(threads: ThreadRegistry) {
    let _t = begin("interactive_unlock::parked_caller_is_idle_and_receives_secret");
    let spawned = "prompter.spawned";
    let server = TestServer::builder("parked-idle")
        .initialized()
        .with_prompter(&format!(
            "touch \"$(dirname \"$0\")/{spawned}\"\nexec sleep 10\n"
        ))
        .start()
        .await;
    let marker = server.dir().join(spawned);

    let client = server.client();
    let waiter =
        tokio::spawn(async move { client.get_application_secret(NS, "app.parked", "key").await });
    assert!(
        wait_until_async(Duration::from_secs(5), || marker.exists()).await,
        "prompter was never spawned"
    );

    // The caller is now parked in wait_for_unlock + wait_for_peer_disconnect.
    let meter = threads.meter().expect("read runtime thread CPU");
    tokio::time::sleep(Duration::from_millis(800)).await;
    meter.assert_idle(
        IDLE_LIMIT,
        "runtime while a caller waits for interactive unlock",
    );

    // Unlock out-of-band (as the real prompter does over SIGIL_SOCKET_PATH).
    server
        .client()
        .unlock_with_password(TEST_PASSWORD)
        .await
        .unwrap();

    let secret = tokio::time::timeout(Duration::from_secs(5), waiter)
        .await
        .expect("parked caller must be released by the unlock")
        .unwrap()
        .expect("parked caller must receive the secret");
    assert!(!secret.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dismissed_prompter_reports_cancelled() {
    let _t = begin("interactive_unlock::dismissed_prompter_reports_cancelled");
    let server = TestServer::builder("dismissed")
        .initialized()
        .with_prompter("sleep 0.2\nexit 0\n")
        .start()
        .await;

    let err = server
        .client()
        .get_application_secret(NS, "app.dismissed", "key")
        .await
        .unwrap_err();
    assert!(matches!(err, ClientError::Cancelled), "got {err:?}");
    assert!(server.service.is_locked().await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prompter_timeout_reports_cancelled_and_reaps_prompter() {
    let _t = begin("interactive_unlock::prompter_timeout_reports_cancelled");
    let pid_file = "prompter.pid";
    let server = TestServer::builder("timeout")
        .initialized()
        .with_prompter(&format!(
            "printf '%d' $$ > \"$(dirname \"$0\")/{pid_file}\"\nexec sleep 30\n"
        ))
        .unlock_timeout(Duration::from_millis(500))
        .start()
        .await;

    let err = server
        .client()
        .get_application_secret(NS, "app.timeout", "key")
        .await
        .unwrap_err();
    assert!(matches!(err, ClientError::Cancelled), "got {err:?}");

    let pid: i32 = std::fs::read_to_string(server.dir().join(pid_file))
        .expect("prompter wrote its pid")
        .trim()
        .parse()
        .unwrap();
    // SAFETY: probing with signal 0 only.
    let alive = unsafe { libc::kill(pid, 0) } == 0;
    assert!(!alive, "timed-out prompter {pid} must be killed and reaped");
}
