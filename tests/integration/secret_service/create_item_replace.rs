//! Regression test for `Collection.CreateItem` replace semantics.
//!
//! The Secret Service spec says: "If replace is set, then it replaces an item
//! already present with the same values for the attributes." Previously the
//! handler always generated a fresh random item id, so every store created a
//! duplicate item. Clients such as gh's go-keyring then accumulated stale
//! copies of the same credential.

use sigil_test_support::TestDir;
use sigil_tests::{begin, private_bus};
use std::collections::HashMap;
use std::sync::Arc;

use sigil_dbus_secrets::{Collection, SecretStruct, Session};
use sigil_vault::{FileVaultStore, SigilService};
use tokio::sync::RwLock;
use zbus::zvariant::{OwnedObjectPath, Value};

#[tokio::test]
async fn create_item_with_replace_keeps_a_single_item() {
    let _t =
        begin("secret_service::create_item_replace::create_item_with_replace_keeps_a_single_item");
    let Some(bus) = private_bus() else {
        return;
    };
    let scratch = TestDir::new("create-item-replace");
    let dir = scratch.path().to_path_buf();

    let service = SigilService::new(FileVaultStore::new(dir.clone()));
    service.unlock_with_password("test-password").await.unwrap();

    let sessions = Arc::new(RwLock::new(HashMap::new()));
    let session_path =
        OwnedObjectPath::try_from("/org/freedesktop/secrets/session/s_test").unwrap();
    sessions.write().await.insert(
        session_path.clone(),
        Arc::new(Session::new_plain(session_path.clone())),
    );

    let collection = Collection {
        id: "login".to_string(),
        service: service.clone(),
        sessions: sessions.clone(),
    };

    let name = format!("com.example.SigilCreateItemTest{}", std::process::id());
    let path = "/org/freedesktop/secrets/collection/login";
    let conn = zbus::connection::Builder::address(bus.address())
        .unwrap()
        .name(name.clone())
        .unwrap()
        .serve_at(path, collection)
        .unwrap()
        .build()
        .await
        .unwrap();

    let mut attributes = HashMap::new();
    attributes.insert("service".to_string(), "gh:github.com".to_string());
    attributes.insert("username".to_string(), "ming2k".to_string());

    let mut properties: HashMap<String, Value<'_>> = HashMap::new();
    properties.insert(
        "org.freedesktop.Secret.Item.Label".to_string(),
        Value::from("test"),
    );
    properties.insert(
        "org.freedesktop.Secret.Item.Attributes".to_string(),
        Value::from(attributes),
    );

    for value in [b"token-one".as_slice(), b"token-two".as_slice()] {
        let secret = SecretStruct {
            session: session_path.clone(),
            parameters: vec![],
            value: value.to_vec(),
            content_type: "text/plain".to_string(),
        };
        conn.call_method(
            Some(name.as_str()),
            path,
            Some("org.freedesktop.Secret.Collection"),
            "CreateItem",
            &(properties.clone(), secret, true),
        )
        .await
        .unwrap();
    }

    let collection = service.get_collection("login").await.unwrap();
    assert_eq!(
        collection.items.len(),
        1,
        "CreateItem with replace=true must not create duplicate items"
    );

    // replace=false allows equal attributes. A later ambiguous replacement
    // must not discard either caller's item.
    for replace in [false, true] {
        let payload = SecretStruct {
            session: session_path.clone(),
            parameters: vec![],
            value: b"another".to_vec(),
            content_type: "text/plain".into(),
        };
        let result = conn
            .call_method(
                Some(name.as_str()),
                path,
                Some("org.freedesktop.Secret.Collection"),
                "CreateItem",
                &(properties.clone(), payload, replace),
            )
            .await;
        if replace {
            assert!(result
                .unwrap_err()
                .to_string()
                .contains("Multiple items match"));
        } else {
            result.unwrap();
        }
        assert_eq!(
            service.get_collection("login").await.unwrap().items.len(),
            2
        );
    }
}
