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
    let proxy = Proxy::new(&conn, SERVICE, PATH, "org.atrium.Sigil.Overlay2").await?;
    match action {
        OverlayAction::Capture {
            name,
            collection,
            save_previous,
            clean,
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
            if clean {
                eprintln!("Warning: all Secret Service clients will see empty collections. Only selected items in '{collection}' can be saved. All other writes will be discarded.");
            }
            let count: u32 = proxy
                .call("Begin", &(&collection, &name, &previous, clean))
                .await?;
            if clean {
                println!(
                    "Clean capture '{name}' · {collection}. Start the app now without signing out."
                );
            } else {
                println!("Capture '{name}' · {collection} · {count} unique baseline items");
                println!("Writes to active overlay targets in this collection are temporary during capture.");
            }
            let selected = match review(&proxy, events, &command, restore, yes).await {
                Ok(items) if !items.is_empty() => items,
                outcome => {
                    let _: () = proxy.call("Cancel", &()).await?;
                    return outcome.map(|_| ());
                }
            };
            let disabled: Vec<String> = proxy.call("Commit", &(&selected, restore)).await?;
            report_disabled(disabled);
            println!(
                "Saved overlay '{name}' · {} targets · {}",
                selected.len(),
                if restore { "disabled" } else { "enabled" }
            );
            if !previous.is_empty() {
                println!("Saved previous state as '{previous}' · disabled");
            }
        }
        OverlayAction::List { .. } | OverlayAction::Show { .. } => {
            let raw: String = proxy.call("List", &()).await?;
            let overlays: Vec<OverlayInfo> = serde_json::from_str(&raw)?;
            if let OverlayAction::Show { name } = action {
                let o = overlays
                    .iter()
                    .find(|o| o.name == name)
                    .ok_or("Overlay not found")?;
                println!("{} · {} · {}", o.name, state(o), o.collection);
                for t in &o.targets {
                    println!(
                        "  {} ({})",
                        target_label(t),
                        format_attributes(&t.attributes)
                    );
                }
            } else if matches!(action, OverlayAction::List { conflicts: true }) {
                print_conflicts(&overlays);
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

async fn review(
    proxy: &Proxy<'_>,
    events: Option<zbus::proxy::SignalStream<'static>>,
    command: &[String],
    restore: bool,
    yes: bool,
) -> Result<Vec<u32>, Error> {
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
        eprintln!("Warning: skipped {excluded} target(s). Multiple items had identical attributes at the start or end of capture, so Sigil could not identify a unique item.");
    }
    if choices.is_empty() {
        println!("No net credential changes eligible for capture.");
        return Ok(Vec::new());
    }
    for owner in choices
        .iter()
        .filter_map(|i| i.active_overlay.as_ref())
        .collect::<std::collections::BTreeSet<_>>()
    {
        if !restore {
            eprintln!("Selecting a target from '{owner}' disables that entire overlay.");
        }
    }
    let selected = select(&choices, yes)?;
    if selected.is_empty() {
        return Err("Capture cancelled".into());
    }
    Ok(selected)
}

fn target_label(target: &sigil_vault::OverlayTarget) -> String {
    target
        .label
        .as_ref()
        .map(|s| s.escape_debug().to_string())
        .unwrap_or_else(|| "[absent]".into())
}

// Group by exact target, never by display label or transitive connectivity.
fn conflict_groups(
    overlays: &[OverlayInfo],
) -> Vec<Vec<(&OverlayInfo, &sigil_vault::OverlayTarget)>> {
    let mut by_target = std::collections::BTreeMap::new();
    for overlay in overlays {
        for target in &overlay.targets {
            by_target
                .entry((&overlay.collection, &target.attributes))
                .or_insert_with(Vec::new)
                .push((overlay, target));
        }
    }
    by_target
        .into_values()
        .filter(|group| group.len() > 1)
        .collect()
}

fn print_conflicts(overlays: &[OverlayInfo]) {
    let groups = conflict_groups(overlays);
    if groups.is_empty() {
        println!("No shared overlay targets.");
    }
    for group in groups {
        let (overlay, target) = group[0];
        println!(
            "{} · {}",
            overlay.collection.escape_debug(),
            format_attributes(&target.attributes)
        );
        for (o, t) in group {
            println!("  {:<22} {:<10} {}", o.name, state(o), target_label(t));
        }
    }
}

fn state(info: &OverlayInfo) -> &'static str {
    if info.enabled {
        "enabled"
    } else {
        "disabled"
    }
}

async fn change(proxy: &Proxy<'_>, name: &str, action: &str) -> Result<(), Error> {
    let disabled: Vec<String> = proxy.call("Change", &(name, action)).await?;
    report_disabled(disabled);
    println!("Overlay '{name}' {action}d.");
    Ok(())
}

fn report_disabled(names: Vec<String>) {
    for name in names {
        println!("Disabled overlay '{name}' due to overlapping targets.");
    }
}

fn format_attributes(attributes: &std::collections::BTreeMap<String, String>) -> String {
    if attributes.is_empty() {
        return "[no attributes]".into();
    }
    attributes
        .iter()
        .map(|(k, v)| format!("{}={}", k.escape_debug(), v.escape_debug()))
        .collect::<Vec<_>>()
        .join(", ")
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
            let attrs = format_attributes(&item.attributes);
            let owner = item
                .active_overlay
                .as_ref()
                .map(|o| format!(" · active: {o}"))
                .unwrap_or_default();
            format!("[{kind}] {} ({attrs}){owner}", item.label.escape_debug())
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
            "Select this item? [Y/n] "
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
            (0..choices.len() as u32).collect()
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_only_direct_overlaps_within_one_collection() {
        let overlay = |collection: &str, name: &str, attrs: &[&str]| OverlayInfo {
            name: name.into(),
            collection: collection.into(),
            enabled: name != "both",
            targets: attrs
                .iter()
                .map(|a| sigil_vault::OverlayTarget {
                    attributes: [("app".into(), a.to_string())].into(),
                    label: Some("same display name".into()),
                })
                .collect(),
        };
        let overlays = [
            overlay("login", "first", &["a"]),
            overlay("login", "both", &["a", "b"]),
            overlay("login", "last", &["b"]),
            overlay("other", "independent", &["a"]),
        ];
        let names: Vec<Vec<_>> = conflict_groups(&overlays)
            .into_iter()
            .map(|g| g.into_iter().map(|(o, _)| o.name.as_str()).collect())
            .collect();
        assert_eq!(names, [["first", "both"], ["both", "last"]]);
    }
}
