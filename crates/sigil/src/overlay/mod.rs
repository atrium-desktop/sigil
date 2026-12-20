mod activity;
pub mod manager;

use crate::cli::OverlayAction;
use sigil_vault::{ChangeKind, OverlayInfo, ReviewItem};
use std::io::{self, IsTerminal, Write};
use zbus::{Connection, Proxy};

type Error = Box<dyn std::error::Error>;
const SERVICE: &str = "org.freedesktop.secrets";
pub const PATH: &str = "/org/atrium/Sigil/Overlay";

pub async fn run(action: OverlayAction) -> Result<(), Error> {
    let conn = Connection::session().await?;
    let proxy = Proxy::new(&conn, SERVICE, PATH, "org.atrium.Sigil.Overlay1").await?;
    match action {
        OverlayAction::Capture {
            name,
            collection,
            save_previous,
            restore,
            yes,
            command,
        } => {
            let path = format!("/org/freedesktop/secrets/collection/{collection}");
            let events = if command.is_empty() {
                Proxy::new(
                    &conn,
                    SERVICE,
                    path.as_str(),
                    "org.freedesktop.Secret.Collection",
                )
                .await?
                .receive_all_signals()
                .await
                .ok()
            } else {
                None
            };
            let previous = save_previous.unwrap_or_default();
            let (count, conflicts): (u32, u32) = proxy
                .call("Begin", &(&collection, &name, &previous))
                .await?;
            println!("Capture '{name}' · {collection} · {count} unique baseline items");
            if conflicts > 0 {
                eprintln!("Excluded {conflicts} duplicate attribute group(s).");
            }
            if let Some(exe) = command.first() {
                let status = std::process::Command::new(exe)
                    .args(&command[1..])
                    .status()?;
                if !status.success() {
                    return Err(format!("Command exited with {status}. Capture cancelled.").into());
                }
            } else {
                activity::wait(events).await?;
            }
            let (review, excluded): (String, u32) = proxy.call("Review", &()).await?;
            let choices: Vec<ReviewItem> = serde_json::from_str(&review)?;
            if excluded > 0 {
                eprintln!("Skipped {excluded} ambiguous or already covered target(s).");
            }
            if choices.is_empty() {
                println!("No net credential changes eligible for capture.");
                return Ok(());
            }
            let selected = select(&choices, yes)?;
            if selected.is_empty() {
                return Err("Capture cancelled".into());
            }
            let _: () = proxy.call("Commit", &(&selected, restore)).await?;
            println!(
                "Saved overlay '{name}' · {} targets · {}",
                selected.len(),
                if restore { "disabled" } else { "enabled" }
            );
            if !previous.is_empty() {
                println!("Saved previous state as '{previous}' · disabled");
            }
        }
        OverlayAction::List | OverlayAction::Show { .. } => {
            let raw: String = proxy.call("List", &()).await?;
            let overlays: Vec<OverlayInfo> = serde_json::from_str(&raw)?;
            if let OverlayAction::Show { name } = action {
                let o = overlays
                    .iter()
                    .find(|o| o.name == name)
                    .ok_or("Overlay not found")?;
                println!("{} · {} · {}", o.name, state(o), o.collection);
                for t in &o.targets {
                    println!("  {t}");
                }
            } else if overlays.is_empty() {
                println!("No overlays. Origin is in use.");
            } else {
                println!(
                    "{:<22} {:<10} {:<12} TARGETS",
                    "NAME", "STATE", "COLLECTION"
                );
                for o in overlays {
                    println!(
                        "{:<22} {:<10} {:<12} {}",
                        o.name,
                        state(&o),
                        o.collection,
                        o.targets.len()
                    );
                }
            }
        }
        OverlayAction::Enable { name } => change(&proxy, &name, "enable").await?,
        OverlayAction::Disable { name } => change(&proxy, &name, "disable").await?,
        OverlayAction::Delete { name } => change(&proxy, &name, "delete").await?,
    }
    Ok(())
}

fn state(info: &OverlayInfo) -> &'static str {
    if info.enabled {
        "enabled"
    } else {
        "disabled"
    }
}

async fn change(proxy: &Proxy<'_>, name: &str, action: &str) -> Result<(), Error> {
    let _: () = proxy.call("Change", &(name, action)).await?;
    println!("Overlay '{name}' {action}d.");
    Ok(())
}

fn select(items: &[ReviewItem], yes: bool) -> Result<Vec<u32>, Error> {
    let count = |kind| items.iter().filter(|item| item.kind == kind).count();
    println!(
        "Final comparison: {} added · {} modified · {} removed",
        count(ChangeKind::Added),
        count(ChangeKind::Modified),
        count(ChangeKind::Deleted)
    );
    if yes {
        return Ok((0..items.len() as u32).collect());
    }
    let choices = items
        .iter()
        .map(|item| {
            let kind = match item.kind {
                ChangeKind::Added => "+added",
                ChangeKind::Modified => "~modified",
                ChangeKind::Deleted => "-deleted",
            };
            let attrs = item
                .attributes
                .iter()
                .map(|(k, v)| format!("{}={}", k.escape_debug(), v.escape_debug()))
                .collect::<Vec<_>>()
                .join(", ");
            format!("[{kind}] {} ({attrs})", item.label.escape_debug())
        })
        .collect::<Vec<_>>();
    if choices.len() > 1 && io::stdin().is_terminal() && io::stderr().is_terminal() {
        let indices = dialoguer::MultiSelect::new()
            .with_prompt("↑↓ Move · Space Select · Enter Confirm · Esc Cancel")
            .items(&choices)
            .interact_opt()?
            .unwrap_or_default();
        return Ok(indices.into_iter().map(|i| i as u32).collect());
    }
    for (i, choice) in choices.iter().enumerate() {
        println!("  [{}] {choice}", i + 1);
    }
    print!(
        "{}",
        if choices.len() == 1 {
            "Save this change? [Y/n] "
        } else {
            "Select numbers (1,2), all or Enter to cancel: "
        }
    );
    io::stdout().flush()?;
    let mut input = String::new();
    if io::stdin().read_line(&mut input)? == 0 {
        return Ok(vec![]);
    }
    let input = input.trim().to_ascii_lowercase();
    if choices.len() == 1 {
        return Ok(if matches!(input.as_str(), "" | "y" | "yes") {
            vec![0]
        } else {
            vec![]
        });
    }
    if input.is_empty() {
        return Ok(vec![]);
    }
    if input == "all" {
        return Ok((0..choices.len() as u32).collect());
    }
    let mut result = std::collections::BTreeSet::new();
    for value in input.split(',') {
        let i = value.trim().parse::<u32>()?;
        if i == 0 || i as usize > choices.len() {
            return Err("Invalid selection".into());
        }
        result.insert(i - 1);
    }
    Ok(result.into_iter().collect())
}
