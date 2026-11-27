use sigil_client::SigilClient;
use sigil_crypto::generate_recovery_key;
use sigil_ipc_server::NativeIpcServer;
use sigil_test_support::poll::wait_for_path_async;
use sigil_test_support::TestDir;
use sigil_tests::begin;
use sigil_vault::{FileVaultStore, SigilService};
use std::time::Duration;

#[tokio::test]
async fn test_recovery_key_ipc_lifecycle() {
    let _t = begin("recovery_key::test_recovery_key_ipc_lifecycle");
    let scratch = TestDir::new("recovery-key");
    let temp_dir = scratch.path().to_path_buf();

    let sock_path = temp_dir.join("native.sock");
    let store = FileVaultStore::new(temp_dir.clone());
    let service = SigilService::new(store);

    let server = NativeIpcServer::new(sock_path.clone(), service.clone());
    tokio::spawn(async move {
        let _ = server.run().await;
    });

    wait_for_path_async(&sock_path, Duration::from_secs(5), "native IPC socket").await;

    let client = SigilClient::new(sock_path);

    // Initial state: locked / uninitialized
    assert!(client.is_locked().await.unwrap());

    // 1. Provision / unlock with initial password
    client
        .unlock_with_password("my-initial-password")
        .await
        .unwrap();
    assert!(!client.is_locked().await.unwrap());

    // 2. Generate and enroll recovery key into Slot 1
    let rkey = generate_recovery_key();
    assert!(rkey.starts_with("SIGIL-RKEY-"));
    client.enroll_recovery_key(&rkey).await.unwrap();

    // 3. Lock the vault
    client.lock().await.unwrap();
    assert!(client.is_locked().await.unwrap());

    // 4. Unlock with recovery key
    client.unlock_with_recovery_key(&rkey).await.unwrap();
    assert!(!client.is_locked().await.unwrap());

    // 5. Lock and unlock with typo-tolerant recovery key (lowercase, spaces instead of dashes)
    client.lock().await.unwrap();
    assert!(client.is_locked().await.unwrap());

    let typo_key = rkey.to_lowercase().replace('-', " ");
    client.unlock_with_recovery_key(&typo_key).await.unwrap();
    assert!(!client.is_locked().await.unwrap());
}
