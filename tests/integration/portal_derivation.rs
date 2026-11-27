use sigil_client::{ClientError, SigilClient};
use sigil_ipc_server::NativeIpcServer;
use sigil_test_support::poll::wait_for_path_async;
use sigil_test_support::TestDir;
use sigil_tests::begin;
use sigil_vault::{FileVaultStore, MasterKey, SigilService};
use std::time::Duration;

#[tokio::test]
async fn test_portal_secret_derivation_and_isolation() {
    let _t = begin("portal_derivation::test_portal_secret_derivation_and_isolation");
    let scratch = TestDir::new("portal-derivation");
    let temp_dir = scratch.path().to_path_buf();

    let sock_path = temp_dir.join("native.sock");
    let store = FileVaultStore::new(temp_dir.clone());
    let service = SigilService::new(store);

    let key = MasterKey::generate();
    service.unlock_with_master_key(key).await.unwrap();

    let server = NativeIpcServer::new(sock_path.clone(), service.clone());
    tokio::spawn(async move {
        let _ = server.run().await;
    });

    wait_for_path_async(&sock_path, Duration::from_secs(5), "native IPC socket").await;

    let client = SigilClient::new(sock_path);

    // 1. Check unlock status
    let locked = client.is_locked().await.unwrap();
    assert!(!locked);

    // 2. Retrieve secret for Firefox
    let firefox_secret = client
        .get_application_secret(
            "atrium.portal.Secret/v1",
            "org.mozilla.Firefox",
            "master-secret",
        )
        .await
        .unwrap();
    assert_eq!(firefox_secret.len(), 32);

    // 3. Retrieve secret again for Firefox -> must be 100% deterministic
    let firefox_secret_repeat = client
        .get_application_secret(
            "atrium.portal.Secret/v1",
            "org.mozilla.Firefox",
            "master-secret",
        )
        .await
        .unwrap();
    assert_eq!(firefox_secret.as_slice(), firefox_secret_repeat.as_slice());

    // 4. Retrieve secret for Chromium -> must be completely isolated
    let chromium_secret = client
        .get_application_secret(
            "atrium.portal.Secret/v1",
            "org.chromium.Chromium",
            "master-secret",
        )
        .await
        .unwrap();
    assert_eq!(chromium_secret.len(), 32);
    assert_ne!(firefox_secret.as_slice(), chromium_secret.as_slice());

    // 5. Lock vault
    client.lock().await.unwrap();
    assert!(client.is_locked().await.unwrap());

    // 6. After lock, retrieving secret fails closed with Locked
    let err = client
        .get_application_secret(
            "atrium.portal.Secret/v1",
            "org.mozilla.Firefox",
            "master-secret",
        )
        .await;
    assert!(matches!(err, Err(ClientError::Locked)));
}
