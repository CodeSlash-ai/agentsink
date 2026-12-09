//! Opt-in timing: with AGENTSINK_PROFILE=1 set, the time spent in each phase and on each workflow
//! file is printed to standard error at the end of the scan. Off by default; when off a timer
//! costs one load of a flag.

use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

static ON: AtomicU8 = AtomicU8::new(2); // 2: not read yet
/// Phase: total time, time outside the phases inside it, calls.
type Totals = HashMap<&'static str, (Duration, Duration, u64)>;
static TOTALS: Mutex<Option<Totals>> = Mutex::new(None);
static FILES: Mutex<Vec<(Duration, String)>> = Mutex::new(Vec::new());

struct Local {
    totals: Totals,
    /// Time spent in the phases inside each open phase.
    inner: Vec<Duration>,
}

impl Drop for Local {
    fn drop(&mut self) {
        flush_into(&mut self.totals);
    }
}

thread_local! { static LOCAL: RefCell<Local> = RefCell::new(Local { totals: HashMap::new(), inner: Vec::new() }); }

fn flush_into(t: &mut Totals) {
    let mut all = TOTALS.lock().unwrap_or_else(|e| e.into_inner());
    let all = all.get_or_insert_with(HashMap::new);
    for (k, (d, own, n)) in t.drain() {
        let e = all.entry(k).or_insert((Duration::ZERO, Duration::ZERO, 0));
        e.0 += d;
        e.1 += own;
        e.2 += n;
    }
}

/// Hand this thread's times to the totals now: a thread that ends may otherwise do it only
/// after `print` has run.
pub fn flush() {
    if on() {
        LOCAL.with(|l| flush_into(&mut l.borrow_mut().totals));
    }
}

pub fn on() -> bool {
    match ON.load(Ordering::Relaxed) {
        0 => false,
        1 => true,
        _ => {
            let v = std::env::var("AGENTSINK_PROFILE").map(|v| !v.is_empty() && v != "0").unwrap_or(false);
            ON.store(u8::from(v), Ordering::Relaxed);
            v
        }
    }
}

/// Times a phase until dropped.
pub struct Timer(Option<(&'static str, Instant)>);

pub fn phase(name: &'static str) -> Timer {
    if !on() {
        return Timer(None);
    }
    LOCAL.with(|l| l.borrow_mut().inner.push(Duration::ZERO));
    Timer(Some((name, Instant::now())))
}

impl Drop for Timer {
    fn drop(&mut self) {
        if let Some((name, at)) = self.0.take() {
            let took = at.elapsed();
            LOCAL.with(|l| {
                let mut l = l.borrow_mut();
                let inner = l.inner.pop().unwrap_or(Duration::ZERO);
                if let Some(parent) = l.inner.last_mut() {
                    *parent += took;
                }
                let e = l.totals.entry(name).or_insert((Duration::ZERO, Duration::ZERO, 0));
                e.0 += took;
                e.1 += took.saturating_sub(inner);
                e.2 += 1;
            });
        }
    }
}

/// Time taken by one workflow file.
pub fn file(took: Duration, name: String) {
    if on() {
        FILES.lock().unwrap_or_else(|e| e.into_inner()).push((took, name));
    }
}

/// Print what was gathered: phases by their own time, then the slowest files.
pub fn print() {
    if !on() {
        return;
    }
    LOCAL.with(|l| flush_into(&mut l.borrow_mut().totals));
    let all = TOTALS.lock().unwrap_or_else(|e| e.into_inner());
    eprintln!("profile: {:<28} {:>10} {:>10} {:>9}  (summed over threads; total includes the phases inside)", "phase", "total_ms", "own_ms", "calls");
    if let Some(t) = all.as_ref() {
        let mut rows: Vec<_> = t.iter().collect();
        rows.sort_by(|a, b| b.1 .1.cmp(&a.1 .1).then_with(|| a.0.cmp(b.0)));
        for (name, (d, own, n)) in rows {
            eprintln!("profile: {name:<28} {:>10.2} {:>10.2} {n:>9}", d.as_secs_f64() * 1000.0, own.as_secs_f64() * 1000.0);
        }
    }
    let mut f = FILES.lock().unwrap_or_else(|e| e.into_inner());
    f.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    for (d, name) in f.iter().take(15) {
        eprintln!("profile: file {:>10.2} {name}", d.as_secs_f64() * 1000.0);
    }
}
