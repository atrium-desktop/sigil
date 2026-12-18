//! `SigilClient` <-> `NativeIpcServer` <-> `SigilService` lifecycle.

use sigil_client::ClientError;
use sigil_tests::{begin, server::TestServer, TEST_PASSWORD};
use sigil_types::LockState;

const NS: &str = "org.example.integration";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lock_unlock_and_secret_derivation_roundtrip() {
    let _t = begin("client_lifecycle::lock_unlock_and_secret_derivation_roundtrip");
    let server = TestServer::builder("lifecycle").initialized().start().await;
    let client = server.client();

    client.ping().await.unwrap();
    assert_eq!(client.get_lock_status().await.unwrap(), LockState::Locked);

    client.unlock_with_password(TEST_PASSWORD).await.unwrap();
    assert_eq!(client.get_lock_status().await.unwrap(), LockState::Unlocked);

    let a1 = client
        .get_application_secret(NS, "app.one", "key")
        .await
        .unwrap();
    let a2 = client
        .get_application_secret(NS, "app.one", "key")
        .await
        .unwrap();
    let b = client
        .get_application_secret(NS, "app.two", "key")
        .await
        .unwrap();
    assert_eq!(
        a1.as_slice(),
        a2.as_slice(),
        "derivation must be deterministic"
    );
    assert_ne!(a1.as_slice(), b.as_slice(), "subjects must be isolated");
    assert!(!a1.is_empty());

    client.lock().await.unwrap();
    assert_eq!(client.get_lock_status().await.unwrap(), LockState::Locked);
    assert!(
        server.service.is_locked().await,
        "client view matches service state"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_password_is_rejected_and_vault_stays_locked() {
    let _t = begin("client_lifecycle::wrong_password_is_rejected_and_vault_stays_locked");
    let server = TestServer::builder("wrong-pw").initialized().start().await;
    let client = server.client();

    assert!(client
        .unlock_with_password("not the password")
        .await
        .is_err());
    assert_eq!(client.get_lock_status().await.unwrap(), LockState::Locked);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn locked_secret_request_fails_closed_without_interactive_unlock() {
    let _t = begin("client_lifecycle::locked_secret_request_fails_closed");
    let server = TestServer::builder("fail-closed")
        .initialized()
        .start()
        .await;

    let err = server
        .client()
        .get_application_secret(NS, "app.one", "key")
        .await
        .unwrap_err();
    assert!(matches!(err, ClientError::Locked), "got {err:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn async_and_sync_rotate_and_recover_roundtrip() {
    let _t = begin("client_lifecycle::async_and_sync_rotate_and_recover_roundtrip");
    let server = TestServer::builder("rotate-sync")
        .initialized()
        .start()
        .await;
    let client = server.client();

    client.unlock_with_password(TEST_PASSWORD).await.unwrap();
    client
        .rotate_password(TEST_PASSWORD, "rotated-passphrase")
        .await
        .unwrap();
    client.lock().await.unwrap();
    assert!(client.unlock_with_password(TEST_PASSWORD).await.is_err());
    client
        .unlock_with_password("rotated-passphrase")
        .await
        .unwrap();

    // Exercise the synchronous client against the same running server on a blocking thread.
    let sock_path = server.socket().to_path_buf();
    tokio::task::spawn_blocking(move || {
        let sync_client = sigil_client::SigilSyncClient::new(sock_path);
        sync_client.ping().unwrap();
        assert!(!sync_client.is_locked().unwrap());

        let sync_sec = sync_client
            .get_application_secret(NS, "org.test.App", "master-secret")
            .unwrap();
        assert_eq!(sync_sec.len(), 32);

        sync_client.lock().unwrap();
        assert!(sync_client.is_locked().unwrap());

        sync_client
            .unlock_with_password("rotated-passphrase")
            .unwrap();
        sync_client
            .rotate_password("rotated-passphrase", "sync-rotated-pass")
            .unwrap();
        sync_client.lock().unwrap();
        assert!(sync_client
            .unlock_with_password("rotated-passphrase")
            .is_err());
        sync_client
            .unlock_with_password("sync-rotated-pass")
            .unwrap();

        sync_client
            .recover_and_sync("sync-rotated-pass", "final-sync-pass")
            .unwrap();
        assert!(!sync_client.is_locked().unwrap());
    })
    .await
    .unwrap();
}
