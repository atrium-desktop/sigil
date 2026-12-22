use clap::Parser;
use sigil_dbus_secrets::{
    spawn_prompt_reaper, spawn_session_reaper, sync_dbus_objects, Collection, SecretServiceDbus,
};
use sigil_ipc_server::{
    InteractiveUnlockConfig, NativeIpcServer, PortalPeerPolicy, PrompterCoordinator,
};
use sigil_types::SecretString;
use sigil_vault::{ensure_secure_dir, FileVaultStore, SigilService, UnlockCoordinator};
use std::error::Error;
use std::process::ExitCode;
use std::sync::Arc;
use tracing::{error, info, warn};
use zbus::connection;
use zeroize::Zeroizing;

mod cli;
mod doctor;
mod import;
mod logind;
mod observe;
mod overlay;
mod terminal;

use cli::Cli;

fn apply_process_hardening() {
    #[cfg(target_os = "linux")]
    unsafe {
        // Disallow ptrace attachment from unprivileged processes and reading /proc/$pid/mem
        if libc::prctl(libc::PR_SET_DUMPABLE, 0) != 0 {
            warn!("Failed to set PR_SET_DUMPABLE to 0");
        }
        // Disable core dumps to prevent dumping sensitive keys / items on crash
        let rlim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::setrlimit(libc::RLIMIT_CORE, &rlim) != 0 {
            warn!("Failed to set RLIMIT_CORE to 0");
        }
        // With a finite quota, MCL_FUTURE can make later allocations abort
        // the process. Reserve the quota for the dedicated LockedKeyBox page.
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limit) == 0
            && limit.rlim_cur == libc::RLIM_INFINITY
            && libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE) != 0
        {
            warn!("Process memory pinning unavailable. Master-key pinning remains mandatory.");
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    // Parse CLI arguments before any daemon initialization or hardening
    let cli = Cli::parse();

    // Logging first so hardening failures (PR_SET_DUMPABLE, RLIMIT_CORE)
    // are actually reported; the subscriber touches no secret material.
    cli.init_logging();
    apply_process_hardening();

    match run(cli).await {
        Ok(code) => code,
        Err(e) => {
            eprintln!("Error: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn run(mut cli: Cli) -> Result<ExitCode, Box<dyn Error>> {
    // Pure IPC / D-Bus / read-only subcommands do not touch local vault files,
    // must not create `data_dir` (e.g. `sigil doctor` checks whether it exists),
    // and must not trigger Argon2id / auto-provisioning from `SIGIL_PASSWORD`.
    match cli.command {
        Some(cli::Commands::Overlay { .. }) => {
            if let Some(cli::Commands::Overlay { action }) = cli.command.take() {
                overlay::run(action).await?;
                return Ok(ExitCode::SUCCESS);
            }
        }
        Some(cli::Commands::Status) => {
            let data_dir = cli.resolve_data_dir();
            let socket_path = cli.resolve_socket_path();
            let client = sigil_client::SigilClient::new(&socket_path);
            match client.ping().await {
                Ok(_) => {
                    let lock_state = client
                        .get_lock_status()
                        .await
                        .unwrap_or(sigil_types::LockState::Locked);
                    println!("Sigil Credential Daemon: RUNNING");
                    println!("Lock State:              {:?}", lock_state);
                    println!("Socket:                  {}", socket_path.display());
                    println!("Storage:                 {}", data_dir.display());
                }
                Err(_) => {
                    println!("Sigil Credential Daemon: STOPPED (Socket unresponsive)");
                    println!("Socket:                  {}", socket_path.display());
                    println!("Storage:                 {}", data_dir.display());
                    println!("\nTo start daemon via systemd: systemctl --user start sigil.socket");
                }
            }
            return Ok(ExitCode::SUCCESS);
        }
        Some(cli::Commands::Lock) => {
            let socket_path = cli.resolve_socket_path();
            let client = sigil_client::SigilClient::new(&socket_path);
            match client.lock().await {
                Ok(_) => {
                    println!("Vault successfully locked. In-memory keys zeroized.");
                    return Ok(ExitCode::SUCCESS);
                }
                Err(e) => {
                    eprintln!("Failed to lock running daemon: {e}");
                    return Ok(ExitCode::FAILURE);
                }
            }
        }
        Some(cli::Commands::Doctor) => {
            let data_dir = cli.resolve_data_dir();
            let socket_path = cli.resolve_socket_path();
            let checks = doctor::run_diagnostics(&data_dir, &socket_path).await;
            println!("\n=== Sigil Desktop Infrastructure Diagnostic Doctor ===\n");
            let mut passed = 0;
            let mut warned = 0;
            let mut failed = 0;

            for c in checks {
                match c.status {
                    doctor::CheckStatus::Pass => {
                        passed += 1;
                        println!("[\x1b[32mPASS\x1b[0m] {}: {}", c.name, c.message);
                    }
                    doctor::CheckStatus::Warn => {
                        warned += 1;
                        println!("[\x1b[33mWARN\x1b[0m] {}: {}", c.name, c.message);
                        if let Some(r) = c.remediation {
                            println!("       \x1b[36mRemediation:\x1b[0m {}", r);
                        }
                    }
                    doctor::CheckStatus::Fail => {
                        failed += 1;
                        println!("[\x1b[31mFAIL\x1b[0m] {}: {}", c.name, c.message);
                        if let Some(r) = c.remediation {
                            println!("       \x1b[36mRemediation:\x1b[0m {}", r);
                        }
                    }
                }
            }
            println!(
                "\nDiagnostics complete: {} passed, {} warnings, {} failures.\n",
                passed, warned, failed
            );
            return Ok(if failed > 0 {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            });
        }
        _ => {}
    }

    if cli.command.is_none() {
        info!(
            pid = std::process::id(),
            "Starting sigil daemon v{}...",
            env!("CARGO_PKG_VERSION")
        );
    }

    let data_dir = cli.resolve_data_dir();
    ensure_secure_dir(&data_dir)?;
    let store = FileVaultStore::new(data_dir.clone());
    let service = SigilService::new(store.clone());

    let needs_local_initial_unlock = matches!(
        cli.command,
        None | Some(cli::Commands::ImportCredentials { .. })
            | Some(cli::Commands::ExportVault { .. })
            | Some(cli::Commands::ImportVault { .. })
    );

    // Resolve headless unlock password if provided via CLI flag, file, or environment variable
    let initial_password: Option<SecretString> = if needs_local_initial_unlock {
        if let Some(ref path) = cli.password_file {
            let content =
                Zeroizing::new(std::fs::read_to_string(path).map_err(|e| {
                    format!("Failed to read password file at {}: {e}", path.display())
                })?);
            Some(SecretString::new(
                content.trim_end_matches(&['\r', '\n'][..]),
            ))
        } else {
            cli.password.take().map(SecretString::new)
        }
    } else {
        None
    };

    let mut vault_pwd_for_backup = initial_password.clone();

    if let Some(pwd) = initial_password {
        if !pwd.is_empty() {
            match service.unlock_with_password(pwd.as_str()).await {
                Ok(_) => info!("Vault initialized/unlocked from CLI password configuration."),
                Err(e) => error!(
                    "Failed to initialize/unlock vault with provided password: {}",
                    e
                ),
            }
        }
    }

    // Handle subcommands if specified (`take()` avoids cloning secret-bearing
    // CLI fields and guarantees every SecretString runs Drop on return).
    if let Some(cmd) = cli.command.take() {
        let is_backup_cmd = matches!(
            cmd,
            cli::Commands::ExportVault { .. } | cli::Commands::ImportVault { .. }
        );
        if !is_backup_cmd {
            vault_pwd_for_backup = None;
        }
        match cmd {
            cli::Commands::Status | cli::Commands::Lock | cli::Commands::Doctor => {
                unreachable!("dispatched before vault initialization")
            }
            cli::Commands::Unlock {
                password,
                password_file,
                recovery_key,
            } => {
                let socket_path = cli.resolve_socket_path();
                let client = sigil_client::SigilClient::new(&socket_path);
                let daemon_running = client.ping().await.is_ok();

                if let Some(rkey) = recovery_key.map(SecretString::new) {
                    if daemon_running {
                        match client.unlock_with_recovery_key(rkey.as_str()).await {
                            Ok(_) => {
                                println!("Vault unlocked successfully via recovery key.");
                                return Ok(ExitCode::SUCCESS);
                            }
                            Err(e) => {
                                eprintln!("Failed to unlock vault via recovery key: {e}");
                                return Ok(ExitCode::FAILURE);
                            }
                        }
                    } else {
                        match service.unlock_with_recovery_key(rkey.as_str()).await {
                            Ok(_) => {
                                println!("Local vault verified and unlocked via recovery key.");
                                return Ok(ExitCode::SUCCESS);
                            }
                            Err(e) => {
                                eprintln!("Failed to unlock local vault via recovery key: {e}");
                                return Ok(ExitCode::FAILURE);
                            }
                        }
                    }
                }

                let pwd: SecretString = if let Some(p) = password {
                    SecretString::new(p)
                } else if let Some(ref pf) = password_file {
                    match std::fs::read_to_string(pf) {
                        Ok(c) => {
                            let c = Zeroizing::new(c);
                            SecretString::new(c.trim_end_matches(&['\r', '\n'][..]))
                        }
                        Err(e) => {
                            eprintln!("Error: Failed to read password file {}: {e}", pf.display());
                            return Ok(ExitCode::FAILURE);
                        }
                    }
                } else {
                    terminal::read_password_prompt("Enter master vault password: ")
                        .unwrap_or_else(|_| SecretString::new(""))
                };

                if pwd.is_empty() {
                    eprintln!("Error: Password cannot be empty.");
                    return Ok(ExitCode::FAILURE);
                }

                if daemon_running {
                    match client.unlock_with_password(pwd.as_str()).await {
                        Ok(_) => {
                            println!("Vault unlocked successfully.");
                            return Ok(ExitCode::SUCCESS);
                        }
                        Err(e) => {
                            eprintln!("Failed to unlock running daemon: {e}");
                            return Ok(ExitCode::FAILURE);
                        }
                    }
                } else {
                    match service.unlock_with_password(pwd.as_str()).await {
                        Ok(_) => {
                            println!("Local vault master password verified successfully.");
                            println!("\n[NOTE] The background daemon is not currently running.");
                            println!("To start the daemon and enable D-Bus Secret Service, run:");
                            println!("    systemctl --user start sigil.service");
                            println!("or start it in the background: sigil &");
                            return Ok(ExitCode::SUCCESS);
                        }
                        Err(e) => {
                            eprintln!("Failed to unlock local vault: {e}");
                            return Ok(ExitCode::FAILURE);
                        }
                    }
                }
            }
            cli::Commands::Recover {
                recovery_secret,
                new_password,
            } => {
                let socket_path = cli.resolve_socket_path();
                let client = sigil_client::SigilClient::new(&socket_path);
                let daemon_running = client.ping().await.is_ok();

                let secret = if let Some(s) = recovery_secret {
                    SecretString::new(s)
                } else {
                    terminal::read_password_prompt(
                        "Enter previous password or emergency recovery key: ",
                    )
                    .unwrap_or_else(|_| SecretString::new(""))
                };

                if secret.is_empty() {
                    eprintln!("Error: Recovery secret cannot be empty.");
                    return Ok(ExitCode::FAILURE);
                }

                let new_pwd = if let Some(p) = new_password {
                    SecretString::new(p)
                } else {
                    terminal::read_password_prompt(
                        "Enter new session password to re-encrypt Slot 0: ",
                    )
                    .unwrap_or_else(|_| SecretString::new(""))
                };

                if new_pwd.is_empty() {
                    eprintln!("Error: New password cannot be empty.");
                    return Ok(ExitCode::FAILURE);
                }

                if daemon_running {
                    match client
                        .recover_and_sync(secret.as_str(), new_pwd.as_str())
                        .await
                    {
                        Ok(_) => {
                            println!("Vault successfully recovered and synchronized with new session password.");
                            return Ok(ExitCode::SUCCESS);
                        }
                        Err(e) => {
                            eprintln!("Recovery failed on running daemon: {e}");
                            return Ok(ExitCode::FAILURE);
                        }
                    }
                } else {
                    match service
                        .recover_and_sync(secret.as_str(), new_pwd.as_str())
                        .await
                    {
                        Ok(_) => {
                            println!(
                                "Local vault successfully recovered and Slot 0 re-synchronized."
                            );
                            println!("\n[NOTE] Start the daemon to resume service: systemctl --user start sigil.service");
                            return Ok(ExitCode::SUCCESS);
                        }
                        Err(e) => {
                            eprintln!("Local vault recovery failed: {e}");
                            return Ok(ExitCode::FAILURE);
                        }
                    }
                }
            }
            cli::Commands::RecoveryKey { action } => match action {
                cli::RecoveryKeyAction::Generate => {
                    let socket_path = cli.resolve_socket_path();
                    let client = sigil_client::SigilClient::new(&socket_path);
                    let daemon_running = client.ping().await.is_ok();

                    let rkey = sigil_crypto::generate_recovery_key();

                    if daemon_running {
                        if client.is_locked().await.unwrap_or(true) {
                            eprintln!("Error: Vault is locked. Please run 'sigil unlock' first.");
                            return Ok(ExitCode::FAILURE);
                        }
                        if let Err(e) = client.enroll_recovery_key(rkey.as_str()).await {
                            eprintln!("Error enrolling recovery key in running daemon: {e}");
                            return Ok(ExitCode::FAILURE);
                        }
                    } else {
                        if service.is_locked().await {
                            let pwd = terminal::read_password_prompt(
                                "Enter master vault password to enroll recovery key: ",
                            )
                            .unwrap_or_else(|_| SecretString::new(""));
                            if let Err(e) = service.unlock_with_password(pwd.as_str()).await {
                                eprintln!("Failed to unlock local vault: {e}");
                                return Ok(ExitCode::FAILURE);
                            }
                        }
                        if let Err(e) = service.enroll_recovery_key(rkey.as_str()).await {
                            eprintln!("Error enrolling recovery key in local vault: {e}");
                            return Ok(ExitCode::FAILURE);
                        }
                    }

                    println!("\n==============================================================");
                    println!("YOUR EMERGENCY RECOVERY KEY:");
                    println!();
                    println!("    {}", rkey.as_str());
                    println!();
                    println!("Write this key down and store it in a secure location.");
                    println!("It can be used to recover access to your credentials if your");
                    println!("system login password is lost or desynchronized.");
                    println!("==============================================================\n");
                    return Ok(ExitCode::SUCCESS);
                }
                cli::RecoveryKeyAction::Verify { key } => {
                    let rkey = if let Some(k) = key {
                        SecretString::new(k)
                    } else {
                        terminal::read_password_prompt("Enter recovery key to verify: ")
                            .unwrap_or_else(|_| SecretString::new(""))
                    };
                    match store.unseal_slot_with_recovery_key(rkey.as_str()) {
                        Ok(_) => {
                            println!("Recovery key is VALID for Slot 1.");
                            return Ok(ExitCode::SUCCESS);
                        }
                        Err(e) => {
                            eprintln!("Recovery key verification FAILED: {e}");
                            return Ok(ExitCode::FAILURE);
                        }
                    }
                }
            },
            cli::Commands::ImportCredentials {
                input,
                collection,
                format,
            } => {
                if service.is_locked().await {
                    let pwd = terminal::read_password_prompt(
                        "Enter master vault password to import credentials: ",
                    )
                    .unwrap_or_else(|_| SecretString::new(""));
                    if let Err(e) = service.unlock_with_password(pwd.as_str()).await {
                        eprintln!("Failed to unlock vault for import: {e}");
                        return Ok(ExitCode::FAILURE);
                    }
                }

                match import::import_credentials_file(
                    &service,
                    &input,
                    &collection,
                    format.as_deref(),
                )
                .await
                {
                    Ok(count) => {
                        println!(
                            "Successfully imported {} credentials into collection '{}'.",
                            count, collection
                        );
                        return Ok(ExitCode::SUCCESS);
                    }
                    Err(e) => {
                        eprintln!("Import failed: {e}");
                        return Ok(ExitCode::FAILURE);
                    }
                }
            }
            cli::Commands::ExportVault {
                output,
                archive_password,
            } => {
                if service.is_locked().await {
                    eprintln!(
                        "Error: Vault must be unlocked with --password or --password-file to perform export."
                    );
                    return Ok(ExitCode::FAILURE);
                }
                let pwd = archive_password
                    .map(SecretString::new)
                    .or_else(|| vault_pwd_for_backup.take())
                    .unwrap_or_else(|| SecretString::new(""));
                if pwd.is_empty() {
                    eprintln!("Error: Archive encryption password required (--archive-password or --password)");
                    return Ok(ExitCode::FAILURE);
                }
                let bytes = service.export_vault_archive(pwd.as_str()).await?;
                drop(pwd);
                {
                    use std::io::Write;
                    use std::os::unix::fs::OpenOptionsExt;
                    let mut file = std::fs::OpenOptions::new()
                        .write(true)
                        .create(true)
                        .truncate(true)
                        .mode(0o600)
                        .open(&output)?;
                    file.write_all(&bytes)?;
                    file.sync_all()?;
                }
                println!("Vault backup successfully exported to {}", output.display());
                return Ok(ExitCode::SUCCESS);
            }
            cli::Commands::ImportVault {
                input,
                archive_password,
            } => {
                if service.is_locked().await {
                    eprintln!(
                        "Error: Vault must be unlocked with --password or --password-file to perform import."
                    );
                    return Ok(ExitCode::FAILURE);
                }
                let bytes = std::fs::read(&input)?;
                let pwd = archive_password
                    .map(SecretString::new)
                    .or_else(|| vault_pwd_for_backup.take())
                    .unwrap_or_else(|| SecretString::new(""));
                if pwd.is_empty() {
                    eprintln!("Error: Archive decryption password required (--archive-password or --password)");
                    return Ok(ExitCode::FAILURE);
                }
                let count = service.import_vault_archive(&bytes, pwd.as_str()).await?;
                println!(
                    "Successfully imported {} credentials from {}",
                    count,
                    input.display()
                );
                return Ok(ExitCode::SUCCESS);
            }
            cli::Commands::Overlay { .. } => unreachable!("dispatched before vault initialization"),
        }
    }
    drop(vault_pwd_for_backup);

    if service.is_locked().await {
        if store.exists() {
            if store.is_desynced() {
                warn!("Vault credentials are desynchronized. Awaiting self-healing recovery via prompter.");
            } else {
                info!("Vault sealed. Awaiting transparent unlock via PAM or native IPC.");
            }
        } else {
            info!(
                "No vault found at {}. Awaiting zero-touch auto-provisioning via PAM on first login.",
                data_dir.display()
            );
        }
    }

    // Track live graphical session lock state from logind (`LockedHint` /
    // `Session.Lock` / `Session.Unlock`) so `PrompterCoordinator` never spawns
    // `sigil-prompter` behind the lock screen.
    let (session_locked_tx, session_locked_rx) = tokio::sync::watch::channel(false);

    // Create one shared interactive prompter coordinator so concurrent unlock
    // requests from both Native IPC (Secret Portal) and D-Bus Secret Service
    // share a single `sigil-prompter` window and a shared crash cooldown.
    let socket_path = cli.resolve_socket_path();
    let prompter_coordinator: Arc<dyn UnlockCoordinator> = Arc::new(
        PrompterCoordinator::new(
            Some(socket_path.clone()),
            InteractiveUnlockConfig {
                enabled: true,
                ..Default::default()
            },
        )
        .with_session_lock_rx(session_locked_rx),
    );

    // Spawn Native IPC server with interactive unlock prompting and strict
    // portal peer authorization enabled (ADR-0009).
    let ipc_service = service.clone();
    let ipc_coordinator = Arc::clone(&prompter_coordinator);
    let mut ipc_handle = tokio::spawn(async move {
        let server = NativeIpcServer::new(socket_path, ipc_service)
            .with_prompter_coordinator(ipc_coordinator)
            .with_portal_peer_policy(PortalPeerPolicy::from_env());
        server.run().await
    });

    // Spawn logind lifecycle listener (always locks on sleep; optionally locks
    // on screen lock when `--lock-on-screen-lock` is enabled; always tracks
    // `session_locked_tx` for prompt suppression).
    logind::spawn_lock_listener(service.clone(), session_locked_tx, cli.lock_on_screen_lock);

    // Setup Secret Service D-Bus interface
    let secret_service =
        SecretServiceDbus::new(service.clone()).with_prompter_coordinator(prompter_coordinator);
    let sessions = secret_service.sessions.clone();
    let prompts = secret_service.prompts.clone();

    let default_login_col = Collection {
        id: "login".into(),
        service: service.clone(),
        sessions: sessions.clone(),
    };
    let overlays = overlay::manager::Manager::new(service.clone(), sessions.clone());
    let conn = connection::Builder::session()?
        .name("org.freedesktop.secrets")?
        .serve_at("/org/freedesktop/secrets", secret_service)?
        .serve_at(overlay::PATH, overlays.clone())?
        .serve_at(
            "/org/freedesktop/secrets/collection/login",
            default_login_col.clone(),
        )?
        .serve_at(
            "/org/freedesktop/secrets/aliases/default",
            default_login_col,
        )?
        .build()
        .await?;

    overlays.watch_disconnects(&conn).await?;
    // Register any additional persisted collections and items so they are
    // immediately addressable on D-Bus after daemon restarts.
    sync_dbus_objects(&conn, &service, &sessions).await;

    // Also re-sync D-Bus collection/item objects whenever the vault unlocks
    // (via PAM, native IPC `sigil unlock`, interactive prompt, or recovery)
    // so long-lived D-Bus clients see newly loaded collections immediately.
    {
        let sync_conn = conn.clone();
        let sync_service = service.clone();
        let sync_sessions = sessions.clone();
        let mut unlock_rx = service.subscribe_unlock();
        tokio::spawn(async move {
            while unlock_rx.changed().await.is_ok() {
                sync_dbus_objects(&sync_conn, &sync_service, &sync_sessions).await;
            }
        });
    }

    spawn_session_reaper(conn.clone(), sessions);
    spawn_prompt_reaper(conn.clone(), prompts);
    let _conn = conn;

    info!("sigil successfully registered on D-Bus as org.freedesktop.secrets.");

    // Wait for SIGTERM, SIGINT, or unexpected Native IPC server termination and
    // explicitly zeroize in-memory keys before exit.
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let exit_code = tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            info!("Received SIGINT; locking vault and shutting down.");
            ExitCode::SUCCESS
        }
        _ = sigterm.recv() => {
            info!("Received SIGTERM; locking vault and shutting down.");
            ExitCode::SUCCESS
        }
        res = &mut ipc_handle => {
            match res {
                Ok(Err(e)) => error!("Native IPC server terminated with error: {}", e),
                Ok(Ok(())) => error!("Native IPC server exited unexpectedly"),
                Err(e) => error!("Native IPC server task panicked: {}", e),
            }
            ExitCode::FAILURE
        }
    };
    if let Err(e) = service.lock().await {
        warn!("Error locking vault during shutdown: {}", e);
    }

    Ok(exit_code)
}
