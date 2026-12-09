//! Regular expressions with infallible, Python-like helpers. A pattern without look-around or
//! back-references runs on the linear-time engine; the others on a backtracking one.

use fancy_regex::Regex as Fancy;
use regex_automata::meta::Regex as Plain;
use regex_automata::Input;

enum Engine {
    /// The pattern and its number: each thread keeps its own scratch space per pattern, because
    /// the scratch space a pattern hands out itself is fought over when many threads search.
    Plain(Plain, usize),
    Fancy(Fancy),
}

static NEXT_ID: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
type Scratch = (regex_automata::meta::Cache, regex_automata::util::captures::Captures);
thread_local! { static CACHES: std::cell::RefCell<Vec<Option<Scratch>>> = std::cell::RefCell::new(Vec::new()); }

fn with_scratch<R>(re: &Plain, id: usize, f: impl FnOnce(&mut Scratch) -> R) -> R {
    CACHES.with(|c| {
        let mut all = c.borrow_mut();
        if all.len() <= id {
            all.resize_with(id + 1, || None);
        }
        f(all[id].get_or_insert_with(|| (re.create_cache(), re.create_captures())))
    })
}

fn with_cache<R>(re: &Plain, id: usize, f: impl FnOnce(&mut regex_automata::meta::Cache) -> R) -> R {
    with_scratch(re, id, |(cache, _)| f(cache))
}

pub struct Rx(Engine);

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

/// Look-around, atomic groups and back-references need the backtracking engine.
fn needs_backtracking(pat: &str) -> bool {
    let b = pat.as_bytes();
    ["(?=", "(?!", "(?<=", "(?<!", "(?>"].iter().any(|w| pat.contains(w))
        || (1..b.len()).any(|i| b[i - 1] == b'\\' && (b'1'..=b'9').contains(&b[i]) && (i < 2 || b[i - 2] != b'\\'))
}

impl Rx {
    pub fn new(pat: &str) -> Rx {
        let _prof = crate::prof::phase("rx_compile");
        if !needs_backtracking(pat) {
            if let Ok(re) = Plain::new(pat) {
                return Rx(Engine::Plain(re, NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
            }
        }
        // the default limit gives up on long inputs, and giving up reads as "no match"
        let re = fancy_regex::RegexBuilder::new(pat)
            .backtrack_limit(50_000_000)
            .build()
            .unwrap_or_else(|e| panic!("bad regex {pat}: {e}"));
        Rx(Engine::Fancy(re))
    }
    /// A pattern that matches any of the words as they are written: the same answer as asking
    /// `text.contains(word)` of each word, in one pass over the text. No words: no match.
    pub fn literals(words: &[&str]) -> Rx {
        if words.is_empty() {
            return Rx::new(r"[^\s\S]"); // no word: a class with nothing in it, which never matches
        }
        let alt: Vec<String> = words.iter().map(|w| w.chars().map(|c| if r"\.+*?()|[]{}^$#&-~".contains(c) { format!("\\{c}") } else { c.to_string() }).collect()).collect();
        Rx::new(&alt.join("|"))
    }
    pub fn is_match(&self, text: &str) -> bool {
        match &self.0 {
            Engine::Plain(re, id) => with_cache(re, *id, |cache| re.search_half_with(cache, &Input::new(text).earliest(true)).is_some()),
            Engine::Fancy(re) => re.is_match(text).unwrap_or(false),
        }
    }
    pub fn find<'t>(&self, text: &'t str) -> Option<M<'t>> {
        self.find_at(text, 0)
    }
    pub fn find_at<'t>(&self, text: &'t str, pos: usize) -> Option<M<'t>> {
        match &self.0 {
            Engine::Plain(re, id) => {
                if pos > text.len() {
                    return None;
                }
                with_scratch(re, *id, |(cache, caps)| {
                    re.search_captures_with(cache, &Input::new(text).span(pos..text.len()), caps);
                    let whole = caps.get_match()?;
                    Some(M {
                        start: whole.start(),
                        end: whole.end(),
                        groups: (0..caps.group_len()).map(|i| caps.get_group(i).map(|g| (g.start, g.end))).collect(),
                        text,
                    })
                })
            }
            Engine::Fancy(re) => {
                let caps = re.captures_from_pos(text, pos).ok().flatten()?;
                let whole = caps.get(0)?;
                Some(M {
                    start: whole.start(),
                    end: whole.end(),
                    groups: (0..caps.len()).map(|i| caps.get(i).map(|g| (g.start(), g.end()))).collect(),
                    text,
                })
            }
        }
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
    /// Start and end of every match, as `find_all` finds them, without the groups.
    pub fn spans(&self, text: &str) -> Vec<(usize, usize)> {
        let Engine::Plain(re, id) = &self.0 else { return self.find_all(text).iter().map(|m| (m.start, m.end)).collect() };
        let mut out = Vec::new();
        let mut pos = 0;
        with_cache(re, *id, |cache| {
            while pos <= text.len() {
                let Some(m) = re.search_with(cache, &Input::new(text).span(pos..text.len())) else { break };
                pos = if m.end() > m.start() { m.end() } else { next_char(text, m.end()) };
                out.push((m.start(), m.end()));
            }
        });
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

#[cfg(test)]
mod tests {
    use super::Rx;

    #[test]
    fn no_words_match_nothing() {
        let none = Rx::literals(&[]);
        for text in ["", "a", " \n\t", "anything at all"] {
            assert!(!none.is_match(text), "{text:?}");
        }
        assert!(Rx::literals(&["b.c"]).is_match("ab.cd"));
        assert!(!Rx::literals(&["b.c"]).is_match("abxcd"));
    }
}
