//! Caches shared by the threads of one scan. A thread that finds another thread already working
//! out the value it needs waits for it. Two threads cannot end up waiting on each other because
//! the caches form a ladder: a shell script's result only asks for results of scripts one call
//! deeper (the depth is part of the key), then for program summaries, then for single-file facts,
//! and nothing asks back up. A wait still gives up after a few seconds and computes its own copy.
//!
//! Nothing is kept from one scan to the next: each scan starts a new generation (`new_scan`),
//! and a cache from an earlier generation is emptied before it is used.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard, OnceLock};
use std::time::Duration;

static GENERATION: AtomicU64 = AtomicU64::new(0);

/// Start a scan: whatever the caches hold from earlier scans is not used again.
pub fn new_scan() {
    GENERATION.fetch_add(1, Ordering::SeqCst);
}

fn generation() -> u64 {
    GENERATION.load(Ordering::SeqCst)
}

struct State<K, V> {
    generation: u64,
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
        self.state.get_or_init(|| Mutex::new(State { generation: generation(), done: HashMap::new(), busy: HashSet::new() }))
    }

    /// The cache, emptied first if it holds an earlier scan's values.
    fn lock(&self) -> MutexGuard<'_, State<K, V>> {
        let mut st = self.state().lock().unwrap_or_else(|e| e.into_inner());
        let now = generation();
        if st.generation != now {
            st.generation = now;
            st.done.clear();
            st.busy.clear();
        }
        st
    }

    /// The value if it is known. On None the caller has taken the key and must call `put`.
    pub fn take(&self, key: &K) -> Option<V> {
        let mut st = self.lock();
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
        let mut st = self.lock();
        st.busy.remove(key);
        self.ready.notify_all();
    }

    pub fn put(&self, key: K, value: V) {
        let mut st = self.lock();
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
                    let mut st = self.0.lock();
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
        self.lock().done.get(key).cloned()
    }

    /// Known already? Does not take the key.
    pub fn has(&self, key: &K) -> bool {
        self.lock().done.contains_key(key)
    }

    /// Record a value nobody took.
    pub fn note(&self, key: K, value: V) {
        self.lock().done.insert(key, value);
    }
}

/// A memo of one thread, emptied when a new scan starts.
pub struct Memo<K, V> {
    map: RefCell<(u64, HashMap<K, V>)>,
}

impl<K: Eq + Hash, V: Clone> Memo<K, V> {
    pub fn new() -> Self {
        Memo { map: RefCell::new((generation(), HashMap::new())) }
    }

    pub fn get<Q: ?Sized + Eq + Hash>(&self, key: &Q) -> Option<V>
    where
        K: std::borrow::Borrow<Q>,
    {
        let mut m = self.map.borrow_mut();
        let now = generation();
        if m.0 != now {
            *m = (now, HashMap::new());
        }
        m.1.get(key).cloned()
    }

    pub fn insert(&self, key: K, value: V) {
        let mut m = self.map.borrow_mut();
        let now = generation();
        if m.0 != now {
            *m = (now, HashMap::new());
        }
        m.1.insert(key, value);
    }
}

impl<K: Eq + Hash, V: Clone> Default for Memo<K, V> {
    fn default() -> Self {
        Memo::new()
    }
}

thread_local! {
    static CANONICAL: Memo<std::path::PathBuf, Option<std::path::PathBuf>> = Memo::new();
}

/// `std::fs::canonicalize`, asked of the file system once per path and thread in a scan: the
/// files of a repository do not change while it is scanned, and the same paths are resolved many
/// times.
pub fn canonical(path: &std::path::Path) -> Option<std::path::PathBuf> {
    if let Some(hit) = CANONICAL.with(|c| c.get(path)) {
        return hit;
    }
    let found = std::fs::canonicalize(path).ok();
    CANONICAL.with(|c| c.insert(path.to_path_buf(), found.clone()));
    found
}
