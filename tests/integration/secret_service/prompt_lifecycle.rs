use futures_util::StreamExt;
use sigil_dbus_secrets::SecretServiceDbus;
use sigil_test_support::TestDir;
use sigil_tests::{begin, private_bus};
use sigil_vault::{FileVaultStore, SigilService};
use std::ops::Deref;
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};

#[tokio::test]
async fn test_dbus_prompt_lifecycle_dismiss_and_complete() {
    let _t =
        begin("secret_service::prompt_lifecycle::test_dbus_prompt_lifecycle_dismiss_and_complete");
    let Some(bus) = private_bus() else {
        return;
    };
    let scratch = TestDir::new("prompt-lifecycle");
    let dir = scratch.path().to_path_buf();

    let store = FileVaultStore::new(dir.clone());
    // Provision vault so it has data
    store.initialize_with_password("vault-pass-123").unwrap();

    let service = SigilService::new(store);
    assert!(service.is_locked().await);

    let secret_service = SecretServiceDbus::new(service.clone());
    let bus_name = format!("com.example.SigilPromptTest{}", std::process::id());
    let service_path = "/org/freedesktop/secrets";

    // Service side connection hosting org.freedesktop.secrets
    let _server_conn = zbus::connection::Builder::address(bus.address())
        .unwrap()
        .name(bus_name.clone())
        .unwrap()
        .serve_at(service_path, secret_service)
        .unwrap()
        .build()
        .await
        .unwrap();

    // Client side connection (distinct peer on session bus)
    let client_conn = zbus::connection::Builder::address(bus.address())
        .unwrap()
        .build()
        .await
        .unwrap();

    let item_path =
        OwnedObjectPath::try_from("/org/freedesktop/secrets/collection/login/test_item").unwrap();

    // 1. When locked, Unlock() must return a dynamic prompt path (not "/")
    let reply = client_conn
        .call_method(
            Some(bus_name.as_str()),
            service_path,
            Some("org.freedesktop.Secret.Service"),
            "Unlock",
            &(vec![item_path.clone()],),
        )
        .await
        .unwrap();

    let (_unlocked, prompt_path): (Vec<OwnedObjectPath>, OwnedObjectPath) =
        reply.body().deserialize().unwrap();

    // 2. Set up signal stream for Prompt.Completed on prompt_path from client_conn
    let prompt_proxy = zbus::Proxy::new(
        &client_conn,
        bus_name.as_str(),
        prompt_path.as_str(),
        "org.freedesktop.Secret.Prompt",
    )
    .await
    .unwrap();

    let mut signal_stream = prompt_proxy.receive_signal("Completed").await.unwrap();

    // 3. Call Dismiss() -> must emit Completed(dismissed=true, result=[])
    client_conn
        .call_method(
            Some(bus_name.as_str()),
            prompt_path.as_str(),
            Some("org.freedesktop.Secret.Prompt"),
            "Dismiss",
            &(),
        )
        .await
        .unwrap();

    let signal_msg = tokio::time::timeout(std::time::Duration::from_secs(5), signal_stream.next())
        .await
        .expect("Timed out waiting for Completed signal on Dismiss")
        .expect("Should receive Completed signal");

    let (dismissed, result): (bool, OwnedValue) = signal_msg.body().deserialize().unwrap();
    assert!(dismissed, "Completed signal must indicate dismissed=true");
    if let Value::Array(arr) = result.deref() {
        assert!(arr.is_empty(), "Result must be empty when dismissed");
    } else {
        panic!("Result must be an array");
    }

    // 3b. Regression guard: Prompt.Dismiss must emit Completed at most once (no duplicate signal).
    let duplicate =
        tokio::time::timeout(std::time::Duration::from_millis(120), signal_stream.next()).await;
    assert!(
        duplicate.is_err(),
        "Dismiss must not emit a duplicate Completed signal"
    );

    // 4. Prompt object should now be deregistered from ObjectServer
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    let after_dismiss = client_conn
        .call_method(
            Some(bus_name.as_str()),
            prompt_path.as_str(),
            Some("org.freedesktop.Secret.Prompt"),
            "Dismiss",
            &(),
        )
        .await;
    assert!(
        after_dismiss.is_err(),
        "Deregistered prompt must return D-Bus error"
    );

    // 5. Unlock the service and test Prompt completion flow
    let reply2 = client_conn
        .call_method(
            Some(bus_name.as_str()),
            service_path,
            Some("org.freedesktop.Secret.Service"),
            "Unlock",
            &(vec![item_path.clone()],),
        )
        .await
        .unwrap();

    let (_, prompt_path2): (Vec<OwnedObjectPath>, OwnedObjectPath) =
        reply2.body().deserialize().unwrap();

    let prompt_proxy2 = zbus::Proxy::new(
        &client_conn,
        bus_name.as_str(),
        prompt_path2.as_str(),
        "org.freedesktop.Secret.Prompt",
    )
    .await
    .unwrap();
    let mut signal_stream2 = prompt_proxy2.receive_signal("Completed").await.unwrap();

    // Unlock the service before triggering prompt()
    service
        .unlock_with_password("vault-pass-123")
        .await
        .unwrap();

    // Call Prompt.Prompt("")
    client_conn
        .call_method(
            Some(bus_name.as_str()),
            prompt_path2.as_str(),
            Some("org.freedesktop.Secret.Prompt"),
            "Prompt",
            &("",),
        )
        .await
        .unwrap();

    let signal_msg2 =
        tokio::time::timeout(std::time::Duration::from_secs(5), signal_stream2.next())
            .await
            .expect("Timed out waiting for Completed signal on Prompt")
            .expect("Should receive Completed signal on prompt");

    let (dismissed2, result2): (bool, OwnedValue) = signal_msg2.body().deserialize().unwrap();
    assert!(
        !dismissed2,
        "Completed signal must indicate dismissed=false when unlocked"
    );
    if let Value::Array(arr) = result2.deref() {
        assert_eq!(arr.len(), 1, "Should contain the unlocked item path");
    } else {
        panic!("Result must be an array");
    }
}

#[tokio::test]
async fn test_dbus_prompt_owner_isolation_and_disconnect_reaping() {
    let _t = begin(
        "secret_service::prompt_lifecycle::test_dbus_prompt_owner_isolation_and_disconnect_reaping",
    );
    let Some(bus) = private_bus() else {
        return;
    };
    let scratch = TestDir::new("prompt-owner-reap");
    let dir = scratch.path().to_path_buf();

    let store = FileVaultStore::new(dir);
    store.initialize_with_password("vault-pass-123").unwrap();
    let service = SigilService::new(store);

    let secret_service = SecretServiceDbus::new(service);
    let prompts = secret_service.prompts.clone();
    let bus_name = format!("com.example.SigilPromptOwnerTest{}", std::process::id());
    let service_path = "/org/freedesktop/secrets";

    let server_conn = zbus::connection::Builder::address(bus.address())
        .unwrap()
        .name(bus_name.clone())
        .unwrap()
        .serve_at(service_path, secret_service)
        .unwrap()
        .build()
        .await
        .unwrap();

    sigil_dbus_secrets::spawn_prompt_reaper(server_conn.clone(), prompts.clone());

    let peer_a = zbus::connection::Builder::address(bus.address())
        .unwrap()
        .build()
        .await
        .unwrap();
    let peer_b = zbus::connection::Builder::address(bus.address())
        .unwrap()
        .build()
        .await
        .unwrap();

    let item_path =
        OwnedObjectPath::try_from("/org/freedesktop/secrets/collection/login/test_item").unwrap();

    // Peer A opens a dynamic prompt via Service.Unlock().
    let reply = peer_a
        .call_method(
            Some(bus_name.as_str()),
            service_path,
            Some("org.freedesktop.Secret.Service"),
            "Unlock",
            &(vec![item_path],),
        )
        .await
        .unwrap();
    let (_, prompt_path): (Vec<OwnedObjectPath>, OwnedObjectPath) =
        reply.body().deserialize().unwrap();

    // Peer B must be denied from triggering or dismissing Peer A's prompt.
    let hijack_prompt = peer_b
        .call_method(
            Some(bus_name.as_str()),
            prompt_path.as_str(),
            Some("org.freedesktop.Secret.Prompt"),
            "Prompt",
            &("",),
        )
        .await;
    assert!(
        hijack_prompt.is_err(),
        "Non-owner peer must not be allowed to start another peer's prompt"
    );

    let hijack_dismiss = peer_b
        .call_method(
            Some(bus_name.as_str()),
            prompt_path.as_str(),
            Some("org.freedesktop.Secret.Prompt"),
            "Dismiss",
            &(),
        )
        .await;
    assert!(
        hijack_dismiss.is_err(),
        "Non-owner peer must not be allowed to dismiss another peer's prompt"
    );

    // Dropping Peer A disconnects it from the bus -> prompt reaper must remove
    // the exported prompt object and clear it from `prompts`.
    drop(peer_a);

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    loop {
        if prompts.read().await.is_empty() {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "Prompt reaper did not clean up departed peer's prompt in time"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    let after_reap = peer_b
        .call_method(
            Some(bus_name.as_str()),
            prompt_path.as_str(),
            Some("org.freedesktop.Secret.Prompt"),
            "Dismiss",
            &(),
        )
        .await;
    assert!(
        after_reap.is_err(),
        "Reaped prompt must no longer be exported on ObjectServer"
    );
}

#[tokio::test]
async fn test_dbus_prompt_fast_fails_when_session_locked() {
    use sigil_ipc_server::{InteractiveUnlockConfig, PrompterCoordinator};
    use sigil_vault::UnlockCoordinator;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    let _t =
        begin("secret_service::prompt_lifecycle::test_dbus_prompt_fast_fails_when_session_locked");
    let Some(bus) = private_bus() else {
        return;
    };
    let scratch = TestDir::new("prompt-locked-fast-fail");
    let store = FileVaultStore::new(scratch.path().to_path_buf());
    store.initialize_with_password("vault-pass-123").unwrap();
    let service = SigilService::new(store);
    assert!(service.is_locked().await);

    let (_lock_tx, lock_rx) = tokio::sync::watch::channel(true);
    let coordinator: Arc<dyn UnlockCoordinator> = Arc::new(
        PrompterCoordinator::new(
            None,
            InteractiveUnlockConfig {
                enabled: true,
                prompter_bin: Some(PathBuf::from("/bin/sleep")),
                require_display: false,
                timeout: Duration::from_secs(30),
            },
        )
        .with_session_lock_rx(lock_rx),
    );

    let secret_service =
        SecretServiceDbus::new(service.clone()).with_prompter_coordinator(coordinator);
    let bus_name = format!("com.example.SigilLockedPromptTest{}", std::process::id());
    let service_path = "/org/freedesktop/secrets";

    let _daemon_conn = zbus::connection::Builder::address(bus.address())
        .unwrap()
        .name(bus_name.as_str())
        .unwrap()
        .serve_at(service_path, secret_service)
        .unwrap()
        .build()
        .await
        .unwrap();

    let client_conn = zbus::connection::Builder::address(bus.address())
        .unwrap()
        .build()
        .await
        .unwrap();

    let item_path = OwnedObjectPath::try_from("/org/freedesktop/secrets/collection/login").unwrap();
    let reply = client_conn
        .call_method(
            Some(bus_name.as_str()),
            service_path,
            Some("org.freedesktop.Secret.Service"),
            "Unlock",
            &(vec![item_path],),
        )
        .await
        .unwrap();
    let (unlocked, prompt_path): (Vec<OwnedObjectPath>, OwnedObjectPath) =
        reply.body().deserialize().unwrap();
    assert!(unlocked.is_empty());
    assert_ne!(prompt_path.as_str(), "/");

    let prompt_proxy = zbus::Proxy::new(
        &client_conn,
        bus_name.as_str(),
        prompt_path.as_str(),
        "org.freedesktop.Secret.Prompt",
    )
    .await
    .unwrap();
    let mut signal_stream = prompt_proxy.receive_signal("Completed").await.unwrap();

    let started = Instant::now();
    client_conn
        .call_method(
            Some(bus_name.as_str()),
            prompt_path.as_str(),
            Some("org.freedesktop.Secret.Prompt"),
            "Prompt",
            &("",),
        )
        .await
        .unwrap();

    let signal_msg = tokio::time::timeout(Duration::from_secs(2), signal_stream.next())
        .await
        .expect("Locked session Prompt must emit Completed promptly without hanging")
        .expect("Completed signal expected");
    let (dismissed, result): (bool, OwnedValue) = signal_msg.body().deserialize().unwrap();
    assert!(
        dismissed,
        "Prompt.Completed must report dismissed=true when session is locked"
    );
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "Locked session Prompt must fast-fail (took {:?})",
        started.elapsed()
    );
    if let Value::Array(arr) = result.deref() {
        assert!(arr.is_empty());
    } else {
        panic!("Result must be an array");
    }
}
