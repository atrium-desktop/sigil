//! Collection notifications describe writes. Only the final snapshot determines net changes.
use super::Error;
use futures_util::StreamExt;
use std::io::{self, IsTerminal, Write};
use std::time::{Duration, Instant};
use zbus::proxy::SignalStream;

/// No store handle or secret access is needed while waiting.
pub async fn wait(mut events: Option<SignalStream<'static>>) -> Result<(), Error> {
    println!("Perform your login now. Press Enter to review changes or Ctrl+C to cancel.");
    if events.is_some() {
        println!("Listening for collection activity…");
    } else {
        eprintln!("Live updates unavailable. Press Enter to compare snapshots.");
    }
    io::stdout()
        .flush()
        .map_err(|e| Error::from(e.to_string()))?;
    let start = Instant::now();
    let mut input = tokio::task::spawn_blocking(|| io::stdin().read_line(&mut String::new()));
    let mut counts = [0usize; 3];
    let tty = io::stdout().is_terminal();
    let mut timer = tokio::time::interval(Duration::from_secs(1));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    while let Some(stream) = events.as_mut() {
        tokio::select! {
            biased;
            result = &mut input => return finish(result),
            _ = timer.tick(), if tty => {}
            event = stream.next() => {
                let Some(event) = event else {
                    if tty { println!(); }
                    eprintln!("Live updates stopped. Press Enter to compare snapshots.");
                    break;
                };
                let header = event.header();
                let index = match header.member().map(|m| m.as_str()) {
                    Some("ItemCreated") => 0,
                    Some("ItemChanged") => 1,
                    Some("ItemDeleted") => 2,
                    _ => continue,
                };
                counts[index] += 1;
            }
        }
        let seconds = start.elapsed().as_secs();
        let line = format!(
            "[{:02}:{:02}] Activity: {} created · {} changed · {} deleted   [Enter] Review",
            seconds / 60,
            seconds % 60,
            counts[0],
            counts[1],
            counts[2]
        );
        if tty {
            print!("\r{line}");
            let _ = io::stdout().flush();
        } else {
            println!("{line}");
        }
    }
    finish(input.await)
}

fn finish(result: Result<io::Result<usize>, tokio::task::JoinError>) -> Result<(), Error> {
    match result
        .map_err(|e| Error::from(e.to_string()))?
        .map_err(|e| Error::from(e.to_string()))?
    {
        0 => Err("Capture cancelled".into()),
        _ => Ok(()),
    }
}
