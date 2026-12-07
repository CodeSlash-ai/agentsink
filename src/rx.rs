//! Thin wrapper over fancy-regex (lookaround support) with infallible, Python-like helpers.

use fancy_regex::Regex;

pub struct Rx(pub Regex);

pub struct M<'t> {
    pub start: usize,
    pub end: usize,
    groups: Vec<Option<(usize, usize)>>,
    text: &'t str,
}

impl<'t> M<'t> {
    pub fn get(&self, i: usize) -> Option<&'t str> {
        self.groups.get(i).copied().flatten().map(|(a, b)| &self.text[a..b])
    }
    pub fn as_str(&self) -> &'t str {
        &self.text[self.start..self.end]
    }
    /// First group that took part in the match, like Python's `next(g for g in m.groups() if g)`.
    pub fn first_group(&self) -> Option<&'t str> {
        (1..self.groups.len()).find_map(|i| self.get(i).filter(|s| !s.is_empty()))
    }
    pub fn group_count(&self) -> usize {
        self.groups.len() - 1
    }
}

impl Rx {
    pub fn new(pat: &str) -> Rx {
        Rx(Regex::new(pat).unwrap_or_else(|e| panic!("bad regex {pat}: {e}")))
    }
    pub fn is_match(&self, text: &str) -> bool {
        self.0.is_match(text).unwrap_or(false)
    }
    pub fn find<'t>(&self, text: &'t str) -> Option<M<'t>> {
        self.find_at(text, 0)
    }
    pub fn find_at<'t>(&self, text: &'t str, pos: usize) -> Option<M<'t>> {
        let caps = self.0.captures_from_pos(text, pos).ok().flatten()?;
        let whole = caps.get(0)?;
        Some(M {
            start: whole.start(),
            end: whole.end(),
            groups: (0..caps.len()).map(|i| caps.get(i).map(|g| (g.start(), g.end()))).collect(),
            text,
        })
    }
    pub fn find_all<'t>(&self, text: &'t str) -> Vec<M<'t>> {
        let mut out = Vec::new();
        let mut pos = 0;
        while pos <= text.len() {
            match self.find_at(text, pos) {
                Some(m) => {
                    pos = if m.end > m.start { m.end } else { next_char(text, m.end) };
                    out.push(m);
                }
                None => break,
            }
        }
        out
    }
    pub fn replace_all(&self, text: &str, mut f: impl FnMut(&M) -> String) -> String {
        let mut out = String::new();
        let mut last = 0;
        for m in self.find_all(text) {
            out.push_str(&text[last..m.start]);
            out.push_str(&f(&m));
            last = m.end;
        }
        out.push_str(&text[last..]);
        out
    }
}

fn next_char(text: &str, pos: usize) -> usize {
    let mut p = pos + 1;
    while p < text.len() && !text.is_char_boundary(p) {
        p += 1;
    }
    p
}

/// `rx!("pattern")` compiles once and returns `&'static Rx`.
#[macro_export]
macro_rules! rx {
    ($pat:expr) => {{
        static CELL: std::sync::OnceLock<$crate::rx::Rx> = std::sync::OnceLock::new();
        CELL.get_or_init(|| $crate::rx::Rx::new($pat))
    }};
}
