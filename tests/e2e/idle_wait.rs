//! The daemon must stay idle while it waits, measured from `/proc` on the
//! real process. This is the end-to-end guard for postmortem 2026-11-27: a
//! caller parked on interactive unlock drove one daemon worker to 100% CPU.

use std::time::Duration;

use sigil_client::ClientError;
use sigil_test_support::cpu::CpuMeter;
use sigil_tests::{begin, daemon::message, daemon::Daemon, TEST_PASSWORD};
use tokio::io::AsyncWriteExt;

const NS: &str = "org.example.e2e";
/// An idle daemon sits near 0%; the regression pinned a full core (~100%).
const IDLE_LIMIT: f64 = 0.30;
const MEASURE: Duration = Duration::from_millis(1200);

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn parked_unlock_waiter_keeps_daemon_idle_then_completes() {
    let _t = begin("e2e::idle_wait::parked_unlock_waiter_keeps_daemon_idle");
    let Some(daemon) = Daemon::builder("e2e-idle")
        .unlocked_with(TEST_PASSWORD)
        .prompter("exec sleep 20\n")
        .start()
    else {
        return;
    };
    daemon.client().lock().await.unwrap();

    let client = daemon.client();
    let waiter =
        tokio::spawn(async move { client.get_application_secret(NS, "app.idle", "key").await });

    let spawned = daemon.wait_for_event("prompter spawn", Duration::from_secs(5), |e| {
        message(e) == "sigil-prompter spawned"
    });
    assert!(
        spawned["fields"]["prompter_pid"].as_u64().is_some(),
        "{spawned}"
    );
    assert!(
        spawned["span"]["flight"].as_u64().is_some(),
        "flight id must correlate prompter records: {spawned}"
    );

    let meter = CpuMeter::process(daemon.pid()).unwrap();
    tokio::time::sleep(MEASURE).await;
    meter.assert_idle(
        IDLE_LIMIT,
        "sigil daemon while a caller is parked on unlock",
    );

    daemon
        .client()
        .unlock_with_password(TEST_PASSWORD)
        .await
        .unwrap();
    let secret = tokio::time::timeout(Duration::from_secs(5), waiter)
        .await
        .expect("waiter released after unlock")
        .unwrap()
        .expect("waiter receives the secret");
    assert!(!secret.is_empty());

    let finished = daemon.wait_for_event("flight outcome", Duration::from_secs(5), |e| {
        message(e) == "interactive unlock flight finished"
    });
    assert_eq!(finished["fields"]["outcome"], "Unlocked", "{finished}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dismissed_prompt_cancels_and_logs_reason() {
    let _t = begin("e2e::idle_wait::dismissed_prompt_cancels_and_logs_reason");
    let Some(daemon) = Daemon::builder("e2e-dismiss")
        .unlocked_with(TEST_PASSWORD)
        .prompter("sleep 0.3\nexit 0\n")
        .start()
    else {
        return;
    };
    daemon.client().lock().await.unwrap();

    let err = daemon
        .client()
        .get_application_secret(NS, "app.dismiss", "key")
        .await
        .unwrap_err();
    assert!(matches!(err, ClientError::Cancelled), "got {err:?}");

    let ended = daemon.wait_for_event("wait-ended record", Duration::from_secs(5), |e| {
        message(e) == "interactive unlock wait ended"
    });
    assert_eq!(ended["fields"]["reason"], "prompter_exited", "{ended}");
    assert_eq!(ended["fields"]["unlocked"], false, "{ended}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn silent_connected_peer_does_not_cost_cpu() {
    let _t = begin("e2e::idle_wait::silent_connected_peer_does_not_cost_cpu");
    let Some(daemon) = Daemon::builder("e2e-silent")
        .unlocked_with(TEST_PASSWORD)
        .start()
    else {
        return;
    };

    // A peer that connects and sends a partial header, then goes quiet.
    let mut peer = tokio::net::UnixStream::connect(daemon.socket())
        .await
        .unwrap();
    peer.write_all(b"SI").await.unwrap();

    let meter = CpuMeter::process(daemon.pid()).unwrap();
    tokio::time::sleep(MEASURE).await;
    meter.assert_idle(IDLE_LIMIT, "sigil daemon with a silent connected peer");

    // And the daemon still serves everyone else.
    daemon.client().ping().await.unwrap();
    drop(peer);
}
