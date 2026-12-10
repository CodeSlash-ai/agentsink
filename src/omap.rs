//! Small insertion-ordered string map (workflows are tiny; order keeps reports stable).

#[derive(Clone, Debug)]
pub struct OMap<V> {
    pub items: Vec<(String, V)>,
}

impl<V> Default for OMap<V> {
    fn default() -> Self {
        OMap { items: Vec::new() }
    }
}

impl<V> OMap<V> {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn get(&self, key: &str) -> Option<&V> {
        self.items.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }
    pub fn contains(&self, key: &str) -> bool {
        self.get(key).is_some()
    }
    pub fn insert(&mut self, key: impl Into<String>, value: V) {
        let key = key.into();
        match self.items.iter_mut().find(|(k, _)| *k == key) {
            Some(slot) => slot.1 = value,
            None => self.items.push((key, value)),
        }
    }
    pub fn remove(&mut self, key: &str) {
        self.items.retain(|(k, _)| k != key);
    }
    pub fn iter(&self) -> impl Iterator<Item = (&String, &V)> {
        self.items.iter().map(|(k, v)| (k, v))
    }
    pub fn values(&self) -> impl Iterator<Item = &V> {
        self.items.iter().map(|(_, v)| v)
    }
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
    pub fn extend_from(&mut self, other: &OMap<V>)
    where
        V: Clone,
    {
        // a step's result carries every file the job tracks so far: with one search per key the
        // merge would cost the square of their number at every step
        if other.items.len() < 16 {
            for (k, v) in other.iter() {
                self.insert(k.clone(), v.clone());
            }
            return;
        }
        let mut at: std::collections::HashMap<String, usize> = std::collections::HashMap::with_capacity(self.items.len());
        for (i, (k, _)) in self.items.iter().enumerate() {
            at.entry(k.clone()).or_insert(i);
        }
        for (k, v) in other.iter() {
            match at.get(k) {
                Some(&i) => self.items[i].1 = v.clone(),
                None => {
                    at.insert(k.clone(), self.items.len());
                    self.items.push((k.clone(), v.clone()));
                }
            }
        }
    }
}
