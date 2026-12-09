//! Caches shared by the threads of one scan. A thread that finds another thread already working
//! out the value it needs waits for it. Two threads cannot end up waiting on each other because
//! the caches form a ladder: a shell script's result only asks for results of scripts one call
//! deeper (the depth is part of the key), then for program summaries, then for single-file facts,
//! and nothing asks back up. A wait still gives up after a few seconds and computes its own copy.

use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::Duration;

struct State<K, V> {
    done: HashMap<K, V>,
    busy: HashSet<K>,
}

pub struct Shared<K, V> {
    state: OnceLock<Mutex<State<K, V>>>,
    ready: Condvar,
}

impl<K: Eq + Hash + Clone, V: Clone> Shared<K, V> {
    pub const fn new() -> Self {
        Shared { state: OnceLock::new(), ready: Condvar::new() }
    }

    fn state(&self) -> &Mutex<State<K, V>> {
        self.state.get_or_init(|| Mutex::new(State { done: HashMap::new(), busy: HashSet::new() }))
    }

    /// The value if it is known. On None the caller has taken the key and must call `put`.
    pub fn take(&self, key: &K) -> Option<V> {
        let mut st = self.state().lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(v) = st.done.get(key) {
                return Some(v.clone());
            }
            if st.busy.contains(key) {
                let (next, timed_out) = match self.ready.wait_timeout(st, Duration::from_secs(5)) {
                    Ok((g, t)) => (g, t.timed_out()),
                    Err(e) => {
                        let (g, t) = e.into_inner();
                        (g, t.timed_out())
                    }
                };
                st = next;
                if !timed_out {
                    continue;
                }
            }
            st.busy.insert(key.clone());
            return None;
        }
    }

    /// Give a taken key back without a value: whoever waits for it works it out themselves.
    pub fn release(&self, key: &K) {
        let mut st = self.state().lock().unwrap_or_else(|e| e.into_inner());
        st.busy.remove(key);
        self.ready.notify_all();
    }

    pub fn put(&self, key: K, value: V) {
        let mut st = self.state().lock().unwrap_or_else(|e| e.into_inner());
        st.busy.remove(&key);
        st.done.insert(key, value);
        self.ready.notify_all();
    }

    /// The value, worked out by `make` if no thread has it yet. Other threads asking meanwhile wait.
    pub fn get_or(&self, key: &K, make: impl FnOnce() -> V) -> V {
        if let Some(v) = self.take(key) {
            return v;
        }
        // hand the key back even if `make` panics, so nobody waits for a value that never comes
        struct Taken<'a, K: Eq + Hash + Clone, V: Clone>(&'a Shared<K, V>, &'a K, bool);
        impl<K: Eq + Hash + Clone, V: Clone> Drop for Taken<'_, K, V> {
            fn drop(&mut self) {
                if !self.2 {
                    let mut st = self.0.state().lock().unwrap_or_else(|e| e.into_inner());
                    st.busy.remove(self.1);
                    self.0.ready.notify_all();
                }
            }
        }
        let mut taken = Taken(self, key, false);
        let v = make();
        taken.2 = true;
        self.put(key.clone(), v.clone());
        v
    }

    /// The value if it is known; never waits and takes nothing.
    pub fn get(&self, key: &K) -> Option<V> {
        self.state().lock().unwrap_or_else(|e| e.into_inner()).done.get(key).cloned()
    }

    /// Known already? Does not take the key.
    pub fn has(&self, key: &K) -> bool {
        self.state().lock().unwrap_or_else(|e| e.into_inner()).done.contains_key(key)
    }

    /// Record a value nobody took.
    pub fn note(&self, key: K, value: V) {
        self.state().lock().unwrap_or_else(|e| e.into_inner()).done.insert(key, value);
    }
}

thread_local! {
    static CANONICAL: std::cell::RefCell<HashMap<std::path::PathBuf, Option<std::path::PathBuf>>> = std::cell::RefCell::new(HashMap::new());
}

/// `std::fs::canonicalize`, asked of the file system once per path and thread: the files of a
/// repository do not change while it is scanned, and the same paths are resolved many times.
pub fn canonical(path: &std::path::Path) -> Option<std::path::PathBuf> {
    if let Some(hit) = CANONICAL.with(|c| c.borrow().get(path).cloned()) {
        return hit;
    }
    let found = std::fs::canonicalize(path).ok();
    CANONICAL.with(|c| c.borrow_mut().insert(path.to_path_buf(), found.clone()));
    found
}

/// Forget the paths resolved on this thread: a new scan may find the files changed.
pub fn forget_paths() {
    CANONICAL.with(|c| c.borrow_mut().clear());
}
