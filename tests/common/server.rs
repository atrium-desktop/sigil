//! In-process native IPC server fixture.

use std::path::{Path, PathBuf};
use std::time::Duration;

use sigil_client::SigilClient;
use sigil_ipc_server::{InteractiveUnlockConfig, NativeIpcServer, PortalPeerPolicy};
use sigil_test_support::{fs::write_script, poll::wait_for_path_async, TestDir};
use sigil_vault::{FileVaultStore, SigilService};
use tokio::task::JoinHandle;

/// Builder for [`TestServer`].
pub struct TestServerBuilder {
    label: String,
    initialized: bool,
    prompter_script: Option<String>,
    unlock_timeout: Duration,
}

impl TestServerBuilder {
    /// Provision the vault with [`crate::TEST_PASSWORD`] and leave it locked.
    pub fn initialized(mut self) -> Self {
        self.initialized = true;
        self
    }

    /// Enable interactive unlock with a fake prompter whose `/bin/sh` body is
    /// `script`. The prompter receives `SIGIL_SOCKET_PATH` like the real one.
    pub fn with_prompter(mut self, script: &str) -> Self {
        self.prompter_script = Some(script.to_owned());
        self
    }

    /// Interactive unlock timeout (default 5s).
    pub fn unlock_timeout(mut self, timeout: Duration) -> Self {
        self.unlock_timeout = timeout;
        self
    }

    /// Start the server and wait until its socket is bound.
    pub async fn start(self) -> TestServer {
        let dir = TestDir::new(&self.label);
        let data_dir = dir.subdir("vault");
        let socket = dir.join("native.sock");
        let store = FileVaultStore::new(data_dir.clone());
        if self.initialized {
            store
                .initialize_with_password(crate::TEST_PASSWORD)
                .expect("initialize test vault");
        }
        let service = SigilService::new(store);

        let mut server = NativeIpcServer::new(socket.clone(), service.clone())
            .with_portal_peer_policy(PortalPeerPolicy::AnySameUid);
        if let Some(body) = self.prompter_script {
            let prompter = write_script(dir.path(), "fake-prompter.sh", &body);
            server = server.with_interactive_unlock_config(InteractiveUnlockConfig {
                enabled: true,
                prompter_bin: Some(prompter),
                require_display: false,
                timeout: self.unlock_timeout,
            });
        }
        let task = tokio::spawn(async move {
            let _ = server.run().await;
        });
        wait_for_path_async(&socket, Duration::from_secs(5), "native IPC socket").await;

        TestServer {
            dir,
            socket,
            service,
            task,
        }
    }
}

/// A running in-process server. The server task is aborted on drop.
pub struct TestServer {
    dir: TestDir,
    socket: PathBuf,
    /// The service behind the socket, for direct state assertions.
    pub service: SigilService,
    task: JoinHandle<()>,
}

impl TestServer {
    /// Start building a server whose scratch directory is tagged `label`.
    pub fn builder(label: &str) -> TestServerBuilder {
        TestServerBuilder {
            label: label.to_owned(),
            initialized: false,
            prompter_script: None,
            unlock_timeout: Duration::from_secs(5),
        }
    }

    /// The bound socket path.
    pub fn socket(&self) -> &Path {
        &self.socket
    }

    /// The scratch directory (for fixture files such as spawn logs).
    pub fn dir(&self) -> &TestDir {
        &self.dir
    }

    /// A client bound to this server.
    pub fn client(&self) -> SigilClient {
        SigilClient::new(&self.socket)
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}
