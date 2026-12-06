//! CPU-time accounting from `/proc` for idle-ness and busy-spin assertions.
//!
//! A component that is *waiting* (for an unlock, a peer, a timer) should burn
//! close to zero CPU. Asserting that turns a silent busy-spin into a fast,
//! explicit test failure instead of a hang.
//!
//! Accounting uses `/proc/<pid>/stat` and `/proc/<pid>/task/<tid>/stat`
//! (`utime + stime`), so it works for the current process, one of its threads,
//! a registered set of threads, or a spawned daemon without ptrace.
//!
//! Prefer a [`ThreadRegistry`] over [`CpuMeter::current_process`] for in-process
//! assertions: a test harness that runs tests as threads of one process (plain
//! `cargo test`) charges every concurrently running test to the process total.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex};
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

/// Kernel thread ids of the threads that belong to one component under test,
/// such as every thread a Tokio runtime starts.
///
/// Register threads from the runtime's `on_thread_start` hook (and the thread
/// that calls `block_on`), then measure them with [`ThreadRegistry::meter`].
/// Threads of other tests in the same process are never counted.
///
/// ```no_run
/// # use sigil_test_support::cpu::ThreadRegistry;
/// let threads = ThreadRegistry::new();
/// threads.register_current();
/// let hook = threads.clone();
/// // tokio::runtime::Builder::new_multi_thread()
/// //     .on_thread_start(move || hook.register_current())
/// ```
#[derive(Clone, Debug, Default)]
pub struct ThreadRegistry {
    tids: Arc<Mutex<Vec<u32>>>,
}

impl ThreadRegistry {
    /// An empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Record the calling thread. Registering a thread twice is a no-op.
    pub fn register_current(&self) {
        let tid = current_tid();
        let mut tids = self.tids.lock().unwrap_or_else(|e| e.into_inner());
        if !tids.contains(&tid) {
            tids.push(tid);
        }
    }

    /// Snapshot of the registered thread ids.
    pub fn tids(&self) -> Vec<u32> {
        self.tids.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Start measuring the registered threads of the current process.
    pub fn meter(&self) -> io::Result<CpuMeter> {
        CpuMeter::start(Target::Threads(std::process::id(), self.clone()))
    }

    /// CPU time per registered thread that is still alive.
    fn read(&self, pid: u32) -> HashMap<u32, Duration> {
        self.tids()
            .into_iter()
            .filter_map(|tid| Some((tid, thread_stat(pid, tid).ok()?.total())))
            .collect()
    }
}

/// What [`CpuMeter`] measures.
#[derive(Clone, Debug)]
enum Target {
    Process(u32),
    Thread(u32, u32),
    Threads(u32, ThreadRegistry),
}

impl Target {
    fn pid(&self) -> u32 {
        match self {
            Target::Process(pid) | Target::Thread(pid, _) | Target::Threads(pid, _) => *pid,
        }
    }
}

/// CPU time at the start of a measurement window.
#[derive(Debug)]
enum Baseline {
    Total(Duration),
    PerThread(HashMap<u32, Duration>),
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
    baseline: Baseline,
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
        let baseline = match &target {
            Target::Process(pid) => Baseline::Total(process_stat(*pid)?.total()),
            Target::Thread(pid, tid) => Baseline::Total(thread_stat(*pid, *tid)?.total()),
            Target::Threads(pid, registry) => Baseline::PerThread(registry.read(*pid)),
        };
        Ok(Self {
            target,
            baseline,
            wall_start: Instant::now(),
        })
    }

    /// CPU and wall time elapsed since the meter was created.
    ///
    /// For a [`ThreadRegistry`], a thread registered after the meter started
    /// counts from zero, and a thread that has exited no longer counts.
    pub fn sample(&self) -> io::Result<CpuSample> {
        let cpu = match (&self.target, &self.baseline) {
            (Target::Process(pid), Baseline::Total(start)) => {
                process_stat(*pid)?.total().saturating_sub(*start)
            }
            (Target::Thread(pid, tid), Baseline::Total(start)) => {
                thread_stat(*pid, *tid)?.total().saturating_sub(*start)
            }
            (Target::Threads(pid, registry), Baseline::PerThread(start)) => registry
                .read(*pid)
                .into_iter()
                .map(|(tid, now)| now.saturating_sub(start.get(&tid).copied().unwrap_or_default()))
                .sum(),
            _ => unreachable!("baseline kind always matches its target"),
        };
        Ok(CpuSample {
            cpu,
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
            let pid = self.target.pid();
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
    fn registry_counts_only_registered_threads() {
        let registry = ThreadRegistry::new();
        registry.register_current();
        registry.register_current();
        assert_eq!(registry.tids(), vec![current_tid()]);

        // An unregistered thread spinning beside an idle registered one must
        // not be charged to the registry.
        let meter = registry.meter().unwrap();
        let spinner = std::thread::spawn(|| {
            let start = Instant::now();
            let mut x = 0u64;
            while start.elapsed() < Duration::from_millis(300) {
                x = std::hint::black_box(x.wrapping_add(1));
            }
        });
        std::thread::sleep(Duration::from_millis(300));
        spinner.join().unwrap();
        meter.assert_idle(0.25, "registered idle thread");

        // A registered thread that spins is charged, even if it registered
        // after the meter started.
        let meter = registry.meter().unwrap();
        let worker_registry = registry.clone();
        std::thread::spawn(move || {
            worker_registry.register_current();
            let start = Instant::now();
            let mut x = 0u64;
            while start.elapsed() < Duration::from_millis(300) {
                x = std::hint::black_box(x.wrapping_add(1));
            }
            // Sample before exit: an exited thread drops out of /proc.
            let util = meter.sample().unwrap().utilization();
            assert!(
                util > 0.5,
                "registered spinner should register as busy, got {util}"
            );
        })
        .join()
        .unwrap();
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
