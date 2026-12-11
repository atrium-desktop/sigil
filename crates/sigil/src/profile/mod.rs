pub mod diff;
pub mod engine;
pub mod model;
pub mod store;

use crate::cli::ProfileAction;
use diff::compute_diff;
use engine::ProfileEngine;
use model::{validate_profile_name, DiffEntry, ProfileError, ProfileState};
use std::io::{self, Write};
use std::process::Command;
use store::{DbusSecretStore, SecretStoreBackend};

/// Entrypoint for `sigil profile <ACTION>`.
pub async fn run_profile_command(action: ProfileAction) -> Result<(), ProfileError> {
    let store = DbusSecretStore::connect_session().await?;
    let engine = ProfileEngine::new(store);
    let result = match action {
        ProfileAction::Record {
            name,
            collection,
            save_previous,
            restore,
            force,
            yes,
            command,
        } => {
            handle_record(
                &engine,
                &name,
                &collection,
                save_previous.as_deref(),
                restore,
                force,
                yes,
                &command,
            )
            .await
        }
        ProfileAction::Use {
            name,
            no_sync,
            dry_run,
            force,
        } => handle_use(&engine, &name, no_sync, dry_run, force).await,
        ProfileAction::List => handle_list(&engine).await,
        ProfileAction::Show { name } => handle_show(&engine, &name).await,
        ProfileAction::Delete { name } => handle_delete(&engine, &name).await,
    };
    engine.into_store().close().await;
    result
}

#[allow(clippy::too_many_arguments)]
async fn handle_record(
    engine: &ProfileEngine<DbusSecretStore>,
    name: &str,
    collection: &str,
    save_previous: Option<&str>,
    restore: bool,
    force: bool,
    yes: bool,
    command: &[String],
) -> Result<(), ProfileError> {
    validate_profile_name(name)?;
    if let Some(prev) = save_previous {
        validate_profile_name(prev)?;
        if prev == name {
            return Err(ProfileError::SamePreviousName(prev.to_string()));
        }
    }

    // Fail fast before interactive login if target or --save-previous profile
    // already exists without --force.
    let existing_profiles = engine.store().list_profiles().await?;
    if !force && existing_profiles.iter().any(|p| p.name == name) {
        return Err(ProfileError::AlreadyExists(name.to_string()));
    }
    if let Some(prev) = save_previous {
        if !force && existing_profiles.iter().any(|p| p.name == prev) {
            return Err(ProfileError::AlreadyExists(prev.to_string()));
        }
    }

    let before = engine.store().snapshot_collection(collection).await?;

    if command.is_empty() {
        println!(
            "Recording changes on collection '{collection}' ({} baseline items).",
            before.items.len()
        );
        print!("Perform your login now, then press Enter to compute diff (Ctrl-C to cancel)... ");
        io::stdout().flush().ok();
        let mut line = String::new();
        let bytes = io::stdin()
            .read_line(&mut line)
            .map_err(|e| ProfileError::Backend(format!("Failed to read stdin: {e}")))?;
        if bytes == 0 {
            return Err(ProfileError::Cancelled);
        }
    } else {
        println!(
            "Recording changes on collection '{collection}' while running `{}`...",
            command.join(" ")
        );
        let status = Command::new(&command[0])
            .args(&command[1..])
            .status()
            .map_err(|e| {
                ProfileError::Backend(format!("Failed to launch '{}': {e}", command[0]))
            })?;
        if !status.success() {
            eprintln!("Warning: wrapped command exited with {status}; continuing to compute diff.");
        }
    }

    let after = engine.store().snapshot_collection(collection).await?;
    let diff = compute_diff(&before, &after);

    if diff.is_empty() {
        println!("No credential additions or modifications detected in '{collection}'.");
        return Ok(());
    }

    let selected = select_diff_entries(&diff, name, collection, yes)?;
    if selected.is_empty() {
        return Err(ProfileError::Cancelled);
    }

    let resolved_previous: Option<String> = if let Some(prev) = save_previous {
        Some(prev.to_string())
    } else if !yes && engine.has_untracked_previous(collection, &selected).await? {
        let existing_now = engine.store().list_profiles().await?;
        loop {
            print!(
                "Previous credential is not saved in any profile. Save it too? (enter name or press Enter to skip): "
            );
            io::stdout().flush().ok();
            let mut input = String::new();
            let bytes = io::stdin()
                .read_line(&mut input)
                .map_err(|e| ProfileError::Backend(format!("Failed to read stdin: {e}")))?;
            if bytes == 0 {
                return Err(ProfileError::Cancelled);
            }
            let trimmed = input.trim();
            if trimmed.is_empty() {
                break None;
            }
            if let Err(e) = validate_profile_name(trimmed) {
                eprintln!("{e}");
                continue;
            }
            if trimmed == name {
                eprintln!("{}", ProfileError::SamePreviousName(trimmed.to_string()));
                continue;
            }
            if !force && existing_now.iter().any(|p| p.name == trimmed) {
                eprintln!("{}", ProfileError::AlreadyExists(trimmed.to_string()));
                continue;
            }
            break Some(trimmed.to_string());
        }
    } else {
        None
    };

    let outcome = engine
        .save_recorded_diff(
            name,
            collection,
            &selected,
            resolved_previous.as_deref(),
            restore,
            force,
        )
        .await?;

    if !outcome.synced_previous_profiles.is_empty() {
        println!(
            "Synced refreshed pre-change credential(s) back to: {}",
            outcome.synced_previous_profiles.join(", ")
        );
    }
    match outcome.saved_previous {
        Some(prev) => println!(
            "Saved profile '{}' ({} item(s)) and previous profile '{}'.",
            outcome.saved_profile, outcome.item_count, prev
        ),
        None => {
            if let Some(prev_requested) = save_previous {
                eprintln!(
                    "Note: --save-previous '{prev_requested}' skipped because selected diff had no pre-existing credential."
                );
            }
            println!(
                "Saved profile '{}' ({} item(s)).",
                outcome.saved_profile, outcome.item_count
            );
        }
    }
    if outcome.restored {
        println!("Restored collection '{collection}' to its pre-recording state.");
    }
    Ok(())
}

fn select_diff_entries(
    diff: &[DiffEntry],
    name: &str,
    collection: &str,
    yes: bool,
) -> Result<Vec<DiffEntry>, ProfileError> {
    println!("\nDetected {} change(s) in '{collection}':", diff.len());
    for (idx, entry) in diff.iter().enumerate() {
        println!("  [{}] [{}] {}", idx + 1, entry.kind, entry.after.label);
        println!("      {}", entry.after.attributes.display_summary());
    }

    if yes {
        return Ok(diff.to_vec());
    }

    if diff.len() == 1 {
        print!("\nSave captured credential as '{name}'? [Y/n] ");
        io::stdout().flush().ok();
        let mut answer = String::new();
        let bytes = io::stdin()
            .read_line(&mut answer)
            .map_err(|e| ProfileError::Backend(format!("Failed to read stdin: {e}")))?;
        if bytes == 0 {
            return Err(ProfileError::Cancelled);
        }
        let trimmed = answer.trim().to_ascii_lowercase();
        if trimmed.is_empty() || trimmed == "y" || trimmed == "yes" {
            return Ok(diff.to_vec());
        }
        return Ok(Vec::new());
    }

    print!("\nSelect items to encapsulate (e.g. '1', '1,2', 'all', or empty to cancel): ");
    io::stdout().flush().ok();
    let mut input = String::new();
    let bytes = io::stdin()
        .read_line(&mut input)
        .map_err(|e| ProfileError::Backend(format!("Failed to read stdin: {e}")))?;
    if bytes == 0 {
        return Err(ProfileError::Cancelled);
    }
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if trimmed.eq_ignore_ascii_case("all") {
        return Ok(diff.to_vec());
    }

    let mut chosen_indices = std::collections::BTreeSet::new();
    for token in trimmed.split(',') {
        let idx: usize = token.trim().parse().map_err(|_| {
            ProfileError::Backend(format!("Invalid selection index '{}'", token.trim()))
        })?;
        if idx == 0 || idx > diff.len() {
            return Err(ProfileError::Backend(format!(
                "Selection index {idx} out of range (1..={})",
                diff.len()
            )));
        }
        chosen_indices.insert(idx - 1);
    }
    let chosen = chosen_indices
        .into_iter()
        .map(|i| diff[i].clone())
        .collect();
    Ok(chosen)
}

async fn handle_use(
    engine: &ProfileEngine<DbusSecretStore>,
    name: &str,
    no_sync: bool,
    dry_run: bool,
    force: bool,
) -> Result<(), ProfileError> {
    let plan = engine.plan_use(name, no_sync, force).await?;

    if dry_run {
        println!("Dry run for profile '{}':", plan.target_profile.name);
        if !plan.sync_backs.is_empty() {
            println!("  Sync-back refreshed live credentials:");
            for sb in &plan.sync_backs {
                println!(
                    "    -> '{}' : {} ({})",
                    sb.profile_name,
                    sb.item.target_label,
                    sb.item.target_attrs.display_summary()
                );
            }
        }
        println!("  Apply items:");
        for item in &plan.target_profile.items {
            println!(
                "    -> [{}] {} ({})",
                item.target_collection,
                item.target_label,
                item.target_attrs.display_summary()
            );
        }
        return Ok(());
    }

    let outcome = engine.apply_use(&plan).await?;
    if !outcome.synced_profiles.is_empty() {
        println!(
            "Synced refreshed live credential(s) back to: {}",
            outcome.synced_profiles.join(", ")
        );
    }
    println!(
        "Switched to profile '{}' ({} item(s) applied).",
        outcome.profile_name, outcome.applied_items
    );
    Ok(())
}

async fn handle_list(engine: &ProfileEngine<DbusSecretStore>) -> Result<(), ProfileError> {
    let summaries = engine.list().await?;
    if summaries.is_empty() {
        println!("No credential profiles saved. Run `sigil profile record <NAME>` to create one.");
        return Ok(());
    }

    println!("  {:<20} {:<18} {:<6} TARGET", "NAME", "STATE", "ITEMS");
    for s in summaries {
        let marker = match s.state {
            ProfileState::Active | ProfileState::ActiveModified => "*",
            ProfileState::Inactive => " ",
        };
        let target_summary = s
            .items
            .first()
            .map(|it| it.target_attrs.display_summary())
            .unwrap_or_else(|| "-".to_string());
        let suffix = if s.items.len() > 1 {
            format!(" (+{} more)", s.items.len() - 1)
        } else {
            String::new()
        };
        println!(
            "{marker} {:<20} {:<18} {:<6} {}{}",
            s.name,
            s.state.to_string(),
            s.items.len(),
            target_summary,
            suffix
        );
    }
    Ok(())
}

async fn handle_show(
    engine: &ProfileEngine<DbusSecretStore>,
    name: &str,
) -> Result<(), ProfileError> {
    let summary = engine.show(name).await?;
    println!("Profile: {}", summary.name);
    println!("State:   {}", summary.state);
    println!("Items ({}):", summary.items.len());
    for item in summary.items {
        println!("  - Collection:  {}", item.target_collection);
        println!("    Label:       {}", item.target_label);
        println!("    Attributes:  {}", item.target_attrs.display_summary());
        println!("    Type:        {}", item.content_type);
        println!("    Fingerprint: {}", item.fingerprint.short());
    }
    Ok(())
}

async fn handle_delete(
    engine: &ProfileEngine<DbusSecretStore>,
    name: &str,
) -> Result<(), ProfileError> {
    engine.delete(name).await?;
    println!("Deleted profile '{name}'.");
    Ok(())
}
