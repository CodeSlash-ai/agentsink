//! YAML loading that keeps line numbers and does not turn the `on:` key into a boolean.

use std::collections::HashMap;
use std::path::Path;
use yaml_rust2::parser::{Event, MarkedEventReceiver, Parser};
use yaml_rust2::scanner::{Marker, TScalarStyle};

#[derive(Clone, Debug)]
pub struct YStr {
    pub s: String,
    pub line: usize,
    pub block: bool,
}

impl YStr {
    /// Line number in the file of the `offset`-th line of this string.
    pub fn line_of(&self, offset: usize) -> usize {
        self.line + offset + usize::from(self.block)
    }
}

#[derive(Clone, Debug, Default)]
pub struct YMap {
    pub line: usize,
    pub entries: Vec<(String, Y)>,
}

impl YMap {
    pub fn get(&self, key: &str) -> Option<&Y> {
        self.entries.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v)
    }
    pub fn has(&self, key: &str) -> bool {
        self.get(key).is_some()
    }
    fn set(&mut self, key: String, value: Y) {
        if let Some(slot) = self.entries.iter_mut().find(|(k, _)| *k == key) {
            slot.1 = value;
        } else {
            self.entries.push((key, value));
        }
    }
    pub fn iter(&self) -> impl Iterator<Item = (&String, &Y)> {
        self.entries.iter().map(|(k, v)| (k, v))
    }
}

#[derive(Clone, Debug)]
pub enum Y {
    Null,
    Bool(bool),
    Str(YStr),
    Map(YMap),
    Seq(Vec<Y>, usize),
}

pub static NULL: Y = Y::Null;

impl Y {
    pub fn as_map(&self) -> Option<&YMap> {
        match self {
            Y::Map(m) => Some(m),
            _ => None,
        }
    }
    pub fn as_seq(&self) -> Option<&Vec<Y>> {
        match self {
            Y::Seq(v, _) => Some(v),
            _ => None,
        }
    }
    pub fn as_ystr(&self) -> Option<&YStr> {
        match self {
            Y::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn get(&self, key: &str) -> &Y {
        self.as_map().and_then(|m| m.get(key)).unwrap_or(&NULL)
    }
    pub fn is_str(&self) -> bool {
        matches!(self, Y::Str(_))
    }
    /// Scalar as text; booleans come back the way a workflow author wrote them.
    pub fn text(&self) -> &str {
        match self {
            Y::Str(s) => &s.s,
            Y::Bool(true) => "true",
            Y::Bool(false) => "false",
            _ => "",
        }
    }
    pub fn line(&self) -> usize {
        match self {
            Y::Str(s) => s.line,
            Y::Map(m) => m.line,
            Y::Seq(_, l) => *l,
            _ => 0,
        }
    }
    /// Every string anywhere inside this value.
    pub fn strings<'a>(&'a self, out: &mut Vec<&'a str>) {
        match self {
            Y::Str(s) => out.push(&s.s),
            Y::Map(m) => m.entries.iter().for_each(|(_, v)| v.strings(out)),
            Y::Seq(v, _) => v.iter().for_each(|x| x.strings(out)),
            _ => {}
        }
    }
}

enum Frame {
    Map(YMap, Option<String>, usize),
    Seq(Vec<Y>, usize, usize),
}

struct Builder {
    stack: Vec<Frame>,
    anchors: HashMap<usize, Y>,
    root: Option<Y>,
}

fn plain_scalar(v: &str) -> Option<Y> {
    match v {
        "" | "~" | "null" | "Null" | "NULL" => Some(Y::Null),
        "yes" | "Yes" | "YES" | "true" | "True" | "TRUE" | "on" | "On" | "ON" => Some(Y::Bool(true)),
        "no" | "No" | "NO" | "false" | "False" | "FALSE" | "off" | "Off" | "OFF" => Some(Y::Bool(false)),
        _ => None,
    }
}

impl Builder {
    fn push_value(&mut self, value: Y, anchor: usize) {
        if anchor > 0 {
            self.anchors.insert(anchor, value.clone());
        }
        match self.stack.last_mut() {
            None => self.root = Some(value),
            Some(Frame::Seq(items, _, _)) => items.push(value),
            Some(Frame::Map(map, pending, _)) => match pending.take() {
                None => {
                    // this value is a key
                    *pending = Some(match &value {
                        Y::Str(s) => s.s.clone(),
                        other => other.text().to_string(),
                    });
                }
                Some(key) => {
                    if key == "<<" {
                        let sources: Vec<Y> = match value {
                            Y::Seq(v, _) => v,
                            other => vec![other],
                        };
                        for src in sources {
                            if let Y::Map(m) = src {
                                for (k, v) in m.entries {
                                    if !map.has(&k) {
                                        map.set(k, v);
                                    }
                                }
                            }
                        }
                    } else {
                        map.set(key, value);
                    }
                }
            },
        }
    }
}

impl MarkedEventReceiver for Builder {
    fn on_event(&mut self, ev: Event, mark: Marker) {
        match ev {
            Event::Scalar(v, style, anchor, _) => {
                let is_key = matches!(self.stack.last(), Some(Frame::Map(_, None, _)));
                let block = matches!(style, TScalarStyle::Literal | TScalarStyle::Folded);
                let value = if !is_key && matches!(style, TScalarStyle::Plain) {
                    plain_scalar(&v)
                } else {
                    None
                };
                // A block scalar is reported at its first content line; keep the line of the `|` instead.
                let line = if block { mark.line().saturating_sub(1) } else { mark.line() };
                let value = value.unwrap_or(Y::Str(YStr { s: v, line, block }));
                self.push_value(value, anchor);
            }
            Event::MappingStart(anchor, _) => {
                self.stack.push(Frame::Map(YMap { line: mark.line(), entries: Vec::new() }, None, anchor))
            }
            Event::SequenceStart(anchor, _) => self.stack.push(Frame::Seq(Vec::new(), mark.line(), anchor)),
            Event::MappingEnd => {
                if let Some(Frame::Map(m, _, anchor)) = self.stack.pop() {
                    self.push_value(Y::Map(m), anchor);
                }
            }
            Event::SequenceEnd => {
                if let Some(Frame::Seq(v, line, anchor)) = self.stack.pop() {
                    self.push_value(Y::Seq(v, line), anchor);
                }
            }
            Event::Alias(id) => {
                let v = self.anchors.get(&id).cloned().unwrap_or(Y::Null);
                self.push_value(v, 0);
            }
            _ => {}
        }
    }
}

pub fn parse(text: &str) -> Option<Y> {
    let mut b = Builder { stack: Vec::new(), anchors: HashMap::new(), root: None };
    let mut parser = Parser::new(text.chars());
    parser.load(&mut b, false).ok()?;
    b.root
}

/// Parse a YAML file. None when the file is unreadable, empty or not valid YAML.
/// A file that many steps point at (a composite action, a called workflow), parsed once per thread.
pub fn load_shared(path: &Path) -> Option<std::rc::Rc<Y>> {
    thread_local! { static SEEN: std::cell::RefCell<std::collections::HashMap<std::path::PathBuf, Option<std::rc::Rc<Y>>>> = Default::default(); }
    if let Some(hit) = SEEN.with(|s| s.borrow().get(path).cloned()) {
        return hit;
    }
    let parsed = load(path).map(std::rc::Rc::new);
    SEEN.with(|s| s.borrow_mut().insert(path.to_path_buf(), parsed.clone()));
    parsed
}

pub fn load(path: &Path) -> Option<Y> {
    let bytes = {
        let _t = crate::prof::phase("yaml_read");
        std::fs::read(path).ok()?
    };
    let _t = crate::prof::phase("yaml_parse");
    parse(&String::from_utf8_lossy(&bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_on_key_and_lines() {
        let wf = parse("on: push\njobs:\n  a:\n    steps:\n      - run: |\n          echo one\n          echo two\n").unwrap();
        assert_eq!(wf.get("on").text(), "push");
        let step = &wf.get("jobs").get("a").get("steps").as_seq().unwrap()[0];
        assert_eq!(step.get("run").as_ystr().unwrap().line_of(1), 7);
    }

    #[test]
    fn merge_keys_and_aliases() {
        let wf = parse("base: &b\n  x: one\n  y: two\nuse:\n  <<: *b\n  y: three\n").unwrap();
        assert_eq!(wf.get("use").get("x").text(), "one");
        assert_eq!(wf.get("use").get("y").text(), "three");
    }
}
