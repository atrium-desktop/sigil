//! CPU-time accounting from `/proc` for idle-ness and busy-spin assertions.
//!
//! A component that is *waiting* (for an unlock, a peer, a timer) should burn
//! close to zero CPU. Asserting that turns a silent busy-spin into a fast,
//! explicit test failure instead of a hang.
//!
//! Accounting uses `/proc/<pid>/stat` and `/proc/<pid>/task/<tid>/stat`
//! (`utime + stime`), so it works for the current process, one of its threads,
//! or a spawned daemon without ptrace.

use std::fmt::Write as _;
use std::io;
use std::path::Path;
use std::time::{Duration, Instant};

/// Scheduler state and CPU time of one task, parsed from a `stat` file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskStat {
    /// Single-letter scheduler state (`R`, `S`, `D`, `Z`, ...).
    pub state: char,
    /// User-mode CPU time.
    pub user: Duration,
    /// Kernel-mode CPU time.
    pub system: Duration,
}

impl TaskStat {
    /// Total CPU time (`user + system`).
    pub fn total(&self) -> Duration {
        self.user + self.system
    }
}

fn clock_ticks_per_second() -> u64 {
    // SAFETY: sysconf has no preconditions.
    let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if ticks > 0 {
        ticks as u64
    } else {
        100
    }
}

fn ticks_to_duration(ticks: u64) -> Duration {
    let hz = clock_ticks_per_second();
    Duration::from_nanos(ticks.saturating_mul(1_000_000_000) / hz)
}

/// Parse the contents of a `/proc/.../stat` file.
///
/// The command name (field 2) is parenthesised and may contain spaces or
/// parentheses, so parsing starts after the *last* `)`.
pub fn parse_stat(contents: &str) -> Option<TaskStat> {
    let rest = &contents[contents.rfind(')')? + 1..];
    let fields: Vec<&str> = rest.split_whitespace().collect();
    // After `)`: [0]=state (field 3) ... [11]=utime (14), [12]=stime (15).
    let state = fields.first()?.chars().next()?;
    let utime: u64 = fields.get(11)?.parse().ok()?;
    let stime: u64 = fields.get(12)?.parse().ok()?;
    Some(TaskStat {
        state,
        user: ticks_to_duration(utime),
        system: ticks_to_duration(stime),
    })
}

fn read_stat(path: &Path) -> io::Result<TaskStat> {
    let contents = std::fs::read_to_string(path)?;
    parse_stat(&contents).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unparseable {}", path.display()),
        )
    })
}

/// CPU state of a whole process (all threads, including exited ones).
pub fn process_stat(pid: u32) -> io::Result<TaskStat> {
    read_stat(Path::new(&format!("/proc/{pid}/stat")))
}

/// CPU state of one thread of a process.
pub fn thread_stat(pid: u32, tid: u32) -> io::Result<TaskStat> {
    read_stat(Path::new(&format!("/proc/{pid}/task/{tid}/stat")))
}

/// Kernel thread id of the calling thread.
pub fn current_tid() -> u32 {
    // SAFETY: gettid has no preconditions and cannot fail.
    unsafe { libc::gettid() as u32 }
}

/// One line per thread of `pid`: tid, name, state, user/system CPU.
///
/// A thread in state `R` with a large and growing CPU total while the
/// process should be waiting is the signature of a busy-spin.
pub fn thread_report(pid: u32) -> String {
    let mut out = String::new();
    let Ok(entries) = std::fs::read_dir(format!("/proc/{pid}/task")) else {
        return format!("(no /proc/{pid}/task)\n");
    };
    let mut tids: Vec<u32> = entries
        .filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
        .collect();
    tids.sort_unstable();
    for tid in tids {
        let name = std::fs::read_to_string(format!("/proc/{pid}/task/{tid}/comm"))
            .map(|s| s.trim().to_owned())
            .unwrap_or_else(|_| "?".into());
        match thread_stat(pid, tid) {
            Ok(stat) => {
                let _ = writeln!(
                    out,
                    "  tid={tid:<8} state={} user={:>9.3?} sys={:>9.3?} name={name}",
                    stat.state, stat.user, stat.system
                );
            }
            Err(e) => {
                let _ = writeln!(out, "  tid={tid:<8} name={name} (stat unavailable: {e})");
            }
        }
    }
    out
}

/// What [`CpuMeter`] measures.
#[derive(Clone, Copy, Debug)]
enum Target {
    Process(u32),
    Thread(u32, u32),
}

/// CPU consumed by a process or thread over a wall-clock window.
#[derive(Clone, Copy, Debug)]
pub struct CpuSample {
    /// CPU time used during the window.
    pub cpu: Duration,
    /// Wall-clock length of the window.
    pub wall: Duration,
}

impl CpuSample {
    /// CPU time divided by wall time (`1.0` = one core fully busy).
    pub fn utilization(&self) -> f64 {
        if self.wall.is_zero() {
            return 0.0;
        }
        self.cpu.as_secs_f64() / self.wall.as_secs_f64()
    }
}

/// Measures CPU usage from the moment it is created.
#[derive(Debug)]
pub struct CpuMeter {
    target: Target,
    cpu_start: Duration,
    wall_start: Instant,
}

impl CpuMeter {
    /// Measure a whole process.
    pub fn process(pid: u32) -> io::Result<Self> {
        Self::start(Target::Process(pid))
    }

    /// Measure the current process.
    pub fn current_process() -> Self {
        Self::process(std::process::id()).expect("read /proc/self/stat")
    }

    /// Measure one thread.
    pub fn thread(pid: u32, tid: u32) -> io::Result<Self> {
        Self::start(Target::Thread(pid, tid))
    }

    fn start(target: Target) -> io::Result<Self> {
        Ok(Self {
            target,
            cpu_start: Self::read(target)?.total(),
            wall_start: Instant::now(),
        })
    }

    fn read(target: Target) -> io::Result<TaskStat> {
        match target {
            Target::Process(pid) => process_stat(pid),
            Target::Thread(pid, tid) => thread_stat(pid, tid),
        }
    }

    /// CPU and wall time elapsed since the meter was created.
    pub fn sample(&self) -> io::Result<CpuSample> {
        let now = Self::read(self.target)?.total();
        Ok(CpuSample {
            cpu: now.saturating_sub(self.cpu_start),
            wall: self.wall_start.elapsed(),
        })
    }

    /// Panic if utilization since creation exceeds `max_utilization`.
    ///
    /// Pick a generous bound (e.g. `0.25`): the goal is to catch a spinning
    /// core (`~1.0`), not to benchmark.
    pub fn assert_idle(&self, max_utilization: f64, what: &str) -> CpuSample {
        let sample = self.sample().expect("sample CPU time");
        let util = sample.utilization();
        if util > max_utilization {
            let pid = match self.target {
                Target::Process(pid) | Target::Thread(pid, _) => pid,
            };
            panic!(
                "{what}: expected an idle wait but used {:?} CPU over {:?} wall \
                 ({:.0}% of one core, limit {:.0}%). This is the signature of a \
                 busy-spin (a loop that never parks).\nThreads of pid {pid}:\n{}",
                sample.cpu,
                sample.wall,
                util * 100.0,
                max_utilization * 100.0,
                thread_report(pid)
            );
        }
        sample
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_stat_with_hostile_comm() {
        // comm containing spaces and a ')' must not shift the fields.
        let line = "42 (evil ) name) R 1 42 42 0 -1 4194560 100 0 0 0 250 50 0 0 20 0 4 0 1 2 3";
        let stat = parse_stat(line).unwrap();
        assert_eq!(stat.state, 'R');
        assert_eq!(stat.user, ticks_to_duration(250));
        assert_eq!(stat.system, ticks_to_duration(50));
    }

    #[test]
    fn sleeping_thread_is_idle_and_spinning_thread_is_not() {
        let pid = std::process::id();
        let meter = CpuMeter::thread(pid, current_tid()).unwrap();
        std::thread::sleep(Duration::from_millis(200));
        meter.assert_idle(0.25, "sleeping thread");

        let meter = CpuMeter::thread(pid, current_tid()).unwrap();
        let start = Instant::now();
        let mut x = 0u64;
        while start.elapsed() < Duration::from_millis(300) {
            x = std::hint::black_box(x.wrapping_add(1));
        }
        let util = meter.sample().unwrap().utilization();
        assert!(util > 0.5, "spin loop should register as busy, got {util}");
    }

    #[test]
    fn thread_report_lists_current_thread() {
        let report = thread_report(std::process::id());
        assert!(
            report.contains(&format!("tid={}", current_tid())),
            "{report}"
        );
    }
}
