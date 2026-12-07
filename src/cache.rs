//! Caches shared by the threads of one scan. A thread that finds another thread already working
//! out the value it needs waits for it, unless it is in the middle of working something out
//! itself: then it computes its own copy, so two threads can never wait on each other.

use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::Duration;

thread_local! { static HOLDING: Cell<usize> = Cell::new(0); }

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
            if st.busy.contains(key) && HOLDING.with(|h| h.get()) == 0 {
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
            HOLDING.with(|h| h.set(h.get() + 1));
            return None;
        }
    }

    pub fn put(&self, key: K, value: V) {
        let mut st = self.state().lock().unwrap_or_else(|e| e.into_inner());
        st.busy.remove(&key);
        st.done.insert(key, value);
        HOLDING.with(|h| h.set(h.get().saturating_sub(1)));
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
                    HOLDING.with(|h| h.set(h.get().saturating_sub(1)));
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
