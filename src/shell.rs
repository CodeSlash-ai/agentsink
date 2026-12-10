//! Light, line-based reading of shell scripts: which variables carry tainted text and where it lands.

use crate::model::{merge, merge2, Taint};
use crate::omap::OMap;
use crate::{rx, specs};

pub type TMap = OMap<Vec<Taint>>;

#[derive(Clone, Debug)]
pub struct Sink {
    /// shell-injection | shell-exec | env-injection | github-write | git-write | ci-write | network | comment
    pub kind: &'static str,
    pub line: usize,
    pub detail: String,
    pub taints: Vec<Taint>,
    /// Set when the sink is inside a called script rather than the workflow file itself.
    pub file: Option<String>,
}

#[derive(Clone, Debug)]
pub struct AgentCall {
    pub cli: String,
    pub line: usize,
    pub taints: Vec<Taint>,
    pub same_line: bool,
    pub unsafe_flags: bool,
    pub tools: bool,
    pub file: Option<String>,
    /// How to name the agent in the report, when it is not simply the command `cli`.
    pub what: Option<String>,
}

#[derive(Default, Clone)]
pub struct ScriptResult {
    pub sinks: Vec<Sink>,
    pub agents: Vec<AgentCall>,
    pub outputs: TMap,
    pub env_writes: TMap,
    /// Files left holding tainted text.
    pub files: TMap,
    pub all_taints: Vec<Taint>,
}

/// What a called script did, as seen from the line that called it.
#[derive(Default)]
pub struct Nested {
    pub sinks: Vec<Sink>,
    pub agents: Vec<AgentCall>,
    pub outputs: TMap,
    pub env_writes: TMap,
    /// Text an agent inside the script produced under the attacker's influence (its stdout).
    pub produced: Vec<Taint>,
    /// Outsider text a called program fetched and printed, with no agent in between.
    pub printed: Vec<Taint>,
}

/// Everything `analyze` needs from its caller.
pub trait Host {
    /// Taints of the `${{ }}` expressions in a piece of text.
    fn expr_taints(&mut self, text: &str, line: usize) -> Vec<Taint>;
    /// Turns a taint that entered an agent CLI into the taint of that agent's output.
    fn agent_hop(&mut self, t: &Taint, cli: &str, line: usize) -> Taint;
    /// Follow a call to a script file on this line, if there is one.
    /// Attacker text a command reads while the job runs: the event file, `gh issue view` and the like.
    fn runtime_taints(&mut self, _text: &str, _line: usize) -> Vec<Taint> {
        Vec::new()
    }
    fn call(&mut self, _text: &str, _line: usize, _vars: &TMap, _files: &mut TMap, _here: &[Taint]) -> Option<Nested> {
        None
    }
    /// Read program code written inline (a heredoc fed to an interpreter, `python -c`, `node -e`).
    fn inline(&mut self, _code: &str, _ext: &str, _line: usize, _vars: &TMap, _here: &[Taint]) -> Option<Nested> {
        None
    }
    /// A command of the host's own CI system that writes (`glab mr note`, `az repos pr update`),
    /// when the line holds one: the kind of sink and what happens to the text.
    fn write_sink(&mut self, _text: &str) -> Option<(&'static str, &'static str)> {
        None
    }
}

pub(crate) fn logical_lines(script: &str) -> Vec<(usize, String)> {
    let (mut out, mut buf, mut start) = (Vec::new(), String::new(), 0);
    for (i, raw) in script.split('\n').enumerate() {
        if buf.is_empty() {
            start = i;
        }
        let trimmed = raw.trim_end();
        if let Some(head) = trimmed.strip_suffix('\\') {
            buf.push_str(head);
            buf.push(' ');
            continue;
        }
        let whole = if buf.is_empty() {
            raw.to_string()
        } else {
            let mut w = std::mem::take(&mut buf);
            w.push_str(raw);
            w
        };
        // a jq or yq program in single quotes that runs on over the next lines is one command
        if open_program(&whole) {
            buf = whole;
            buf.push(' ');
            continue;
        }
        out.push((start, whole));
        buf.clear();
    }
    if !buf.is_empty() {
        out.push((start, buf));
    }
    out
}

/// Does the text start a `jq` or `yq` program in single quotes and not finish it? Double-quoted
/// stretches are skipped, so an apostrophe inside one does not count. Bounded, so that a miscount
/// cannot swallow the rest of a script.
fn open_program(text: &str) -> bool {
    if !(text.contains("jq") || text.contains("yq")) || !text.contains('\'') || text.len() > 6000 || text.contains("<<") {
        return false;
    }
    if !rx!(r"(?:^|[\s|;&(])(?:jq|yq)\s").is_match(text) {
        return false;
    }
    let (mut single, mut double, mut skip) = (false, false, false);
    let mut prev = ' ';
    for c in text.chars() {
        let before = std::mem::replace(&mut prev, c);
        if c == '#' && !single && !double && !skip && before.is_whitespace() {
            break; // the rest is a comment
        }
        if skip {
            skip = false;
        } else if single {
            single = c != '\'';
        } else if c == '\\' {
            skip = true;
        } else if c == '"' {
            double = !double;
        } else if c == '\'' && !double {
            single = true;
        }
    }
    single
}

/// The whole command that starts on line `line` of a script: its lines joined when it runs on
/// with a backslash. None when no command starts there.
pub fn command_at(script: &str, line_of: impl Fn(usize) -> usize, line: usize) -> Option<String> {
    logical_lines(script).into_iter().find(|(off, _)| line_of(*off) == line).map(|(_, text)| text)
}

/// Line that opens the `{ ... }` or `( ... )` group which the line at `idx` closes, counting the
/// groups opened and closed in between (a JSON object in a `jq` program has braces of its own).
fn group_start(lines: &[(usize, String)], idx: usize, opener: char, reach: usize) -> Option<usize> {
    let closer = if opener == '{' { '}' } else { ')' };
    let mut depth = 0usize;
    for j in (0..idx).rev().take(reach) {
        let t = lines[j].1.trim();
        if t.starts_with(closer) {
            depth += 1;
        }
        if t.ends_with(opener) && (t.len() == 1 || t.ends_with(&format!(" {opener}")) || t.ends_with(&format!("'{opener}")) || t.ends_with(&format!("\"{opener}"))) {
            if depth == 0 {
                return Some(j);
            }
            depth -= 1;
        }
    }
    None
}

/// Program code on this line or in the heredoc it opens, with the language's file extension:
/// `python3 - <<'EOF'`, `node <<EOF`, `python -c "..."`, `node -e '...'`.
fn inline_code(text: &str, lines: &[(usize, String)], idx: usize) -> Option<(String, &'static str)> {
    if !["python", "node", "bun", "deno"].iter().any(|w| text.contains(w)) {
        return None;
    }
    let m = rx!(r#"(?:^|[|;&(]|\$\()\s*(?:\w+=\S*\s+)*(python[\d.]*|node|bun|deno)\b([^\n|;]*)"#).find(text)?;
    let ext = if m.get(1).unwrap_or("").starts_with("python") { "py" } else { "js" };
    let rest = m.get(2).unwrap_or("");
    if let Some(h) = rx!(r#"<<-?\s*['"]?([A-Za-z_]\w*)['"]?"#).find(rest) {
        let delim = h.get(1).unwrap_or("");
        let mut code = String::new();
        for (_, l) in lines.iter().skip(idx + 1).take(1500) {
            if l.trim() == delim {
                return Some((code, ext));
            }
            code.push_str(l);
            code.push('\n');
        }
        return None;
    }
    // -c / -e with the code in quotes, possibly running on over the following lines
    let flag = rx!(r#"\s-(?:c|e|-eval)\s+(["'])"#).find(rest)?;
    let quote = flag.get(1).unwrap_or("\"");
    let start = text.find(flag.as_str())? + flag.as_str().len();
    let mut code = text[start..].to_string();
    if !code.contains(quote) {
        for (_, l) in lines.iter().skip(idx + 1).take(400) {
            code.push('\n');
            code.push_str(l);
            if l.contains(quote) {
                break;
            }
        }
    }
    Some((code, ext))
}

/// `echo "name<<DELIM"`: the multi-line form of a step output, not a heredoc.
fn names_output(text: &str) -> bool {
    rx!(r#"(?:echo|printf)\s+(?:-\w+\s+)*["']?[A-Za-z_][\w-]*<<"#).is_match(text)
}

fn var_names(text: &str) -> Vec<String> {
    // `$NAME`, `${NAME}`, `${#NAME}`, `${!NAME}` and the positional `$1`, `$@`, `$*`
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(i) = text[from..].find('$') {
        let mut at = from + i + 1;
        from = at;
        if b.get(at) == Some(&b'{') {
            at += 1;
            if matches!(b.get(at), Some(b'#') | Some(b'!')) && b.get(at + 1).map(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'@' | b'*')).unwrap_or(false) {
                at += 1;
            }
        }
        match b.get(at) {
            Some(c) if c.is_ascii_alphabetic() || *c == b'_' => {
                let end = (at..b.len()).find(|k| !(b[*k].is_ascii_alphanumeric() || b[*k] == b'_')).unwrap_or(b.len());
                out.push(text[at..end].to_string());
                from = end;
            }
            Some(c) if c.is_ascii_digit() || matches!(c, b'@' | b'*') => {
                out.push(text[at..at + 1].to_string());
                from = at + 1;
            }
            _ => {}
        }
    }
    out
}

fn word_char(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | '.' | '/' | '-')
}

/// The runs of letters, digits and underscores in a text.
fn runs_of(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).filter(|w| !w.is_empty())
}

/// Does `text` mention the file name as a whole word?
pub fn mentions_file(text: &str, fname: &str) -> bool {
    if fname.is_empty() {
        return false;
    }
    let mut from = 0;
    while let Some(i) = text[from..].find(fname) {
        let (a, b) = (from + i, from + i + fname.len());
        let before = text[..a].chars().next_back().map(word_char).unwrap_or(false);
        // a full stop or dash that ends a sentence is not part of the name ("Read notes.json. Then ...")
        let mut rest = text[b..].chars();
        let after = match (rest.next(), rest.next()) {
            (Some('.' | '-'), next) => next.map(|c| c.is_alphanumeric() || c == '_').unwrap_or(false),
            (Some(c), _) => word_char(c),
            (None, _) => false,
        };
        if !before && !after {
            return true;
        }
        from = a + fname.chars().next().map(|c| c.len_utf8()).unwrap_or(1);
    }
    false
}

const SPECIAL_FILES: [&str; 4] = ["GITHUB_OUTPUT", "GITHUB_ENV", "GITHUB_PATH", "GITHUB_STEP_SUMMARY"];

fn ordinary_file(target: &str) -> bool {
    // a bare `$` or `${` is the start of something the pattern could not read, not a file name
    target.chars().any(|c| c.is_ascii_alphanumeric()) && !SPECIAL_FILES.iter().any(|s| target.contains(s)) && !target.starts_with("/dev/")
}

fn redirect_targets(text: &str) -> Vec<String> {
    if !text.contains('>') && !text.contains("tee") {
        return Vec::new();
    }
    // `2>file`, `>&2` and the second `>` of `>>` are not the start of a redirect to a file; checked
    // by hand, because a look-behind would put every line through the slower matcher
    let b = text.as_bytes();
    rx!(r#">{1,2}\s*"?([\w./${}-]+)"?|\|\s*tee\s+(?:-a\s+)?"?([\w./${}-]+)"?"#)
        .find_all(text)
        .iter()
        .filter(|m| !(b[m.start] == b'>' && m.start > 0 && (b[m.start - 1].is_ascii_digit() || b[m.start - 1] == b'&' || b[m.start - 1] == b'>')))
        .filter_map(|m| m.first_group().map(|s| s.to_string()))
        .collect()
}

fn output_flag_targets(text: &str) -> Vec<String> {
    rx!(r#"(?:--output(?:-file|-last-message)?|-o)[= ]"?([\w./${}-]+)"?"#)
        .find_all(text)
        .iter()
        .filter_map(|m| m.first_group().map(|s| s.to_string()))
        .collect()
}

/// False when the right-hand side is the result of a command that answers with its own data
/// (`$(gh pr list --head "$BRANCH")`, `$(curl ...)`, `$(wc -l ...)`), not with the text it was given.
fn passes_text(rhs: &str) -> bool {
    const PASS: [&str; 20] = [
        "echo", "printf", "cat", "sed", "tr", "awk", "head", "tail", "cut", "jq", "base64", "tee", "sort", "uniq",
        "paste", "fold", "fmt", "envsubst", "python", "python3",
    ];
    // a count, a length or a fixed either-or answer is not the text it was computed from
    if ["length", "wc", "len(", "print(", "grep"].iter().any(|w| rhs.contains(w))
        && rx!(r#"\bjq\s+(?:-\w+\s+)*['"][^'"]*\blength\s*['"]|\|\s*wc\b|\blen\(|print\(\s*['"]\w*['"]\s+if\b|\bgrep\s+-\w*c"#).is_match(rhs)
    {
        return false;
    }
    // only one of a few fixed words is kept
    if rhs.contains("grep") && rx!(r#"\|\s*grep\s+-\w*o\w*\s+['"]\^?\(?[A-Za-z0-9_-]+(?:\\?\|[A-Za-z0-9_-]+)+\)?\$?['"]"#).is_match(rhs) {
        return false;
    }
    let cmds: Vec<String> = rx!(r"\$\(\s*([\w./-]+)|`\s*([\w./-]+)")
        .find_all(rhs)
        .iter()
        .filter_map(|m| m.get(1).or(m.get(2)).map(|s| s.to_string()))
        .collect();
    cmds.is_empty() || cmds.iter().any(|c| {
        let base = c.rsplit('/').next().unwrap_or("");
        PASS.contains(&base) || base == "node"
    })
}

/// `FOO=bar claude ...` is an env prefix on a command, not an assignment we track.
fn command_only(rhs: &str) -> bool {
    if rhs.starts_with("$(") || rhs.starts_with('`') || rhs.starts_with("\"$(") || rhs.starts_with('\'') {
        return false;
    }
    rx!(r"^\S+\s+\S").is_match(rhs) && !rhs.starts_with('"')
}

/// Whether a double-quoted string is open at the end of the line, given whether one was open at
/// its start. Single quotes, escapes and comments are respected well enough for prose-like scripts.
pub(crate) fn quote_open_after(line: &str, mut open: bool) -> bool {
    let mut single = false;
    let mut prev = ' ';
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        let before = std::mem::replace(&mut prev, c);
        match c {
            '\\' if !single => {
                chars.next();
            }
            '\'' if !open => single = !single,
            '"' if !single => open = !open,
            '#' if !open && !single && before.is_whitespace() => break,
            _ => {}
        }
    }
    // an apostrophe in prose ("don't") must not leave the rest of the script looking quoted
    open
}

/// Is tainted text run as code on this line? Piped into a shell or handed to `xargs <command>`
/// counts wherever it sits; for `eval`, `bash -c`, `python -c` and the like it has to come after
/// the construct, because text that is only piped in as data is not executed.
fn runs_tainted(text: &str, tv: &TMap, files: &TMap) -> bool {
    if rx!(r"\|\s*(?:sudo\s+)?(?:bash|sh|zsh)\b|\bxargs\s+(?:-\S+\s+)*[A-Za-z./]").is_match(text) {
        return true;
    }
    let Some(m) = rx!(concat!(
        r"\beval\b|\b(?:bash|sh|zsh|dash)\s+(?:-\w+\s+)*-c\b|\bsource\s",
        r"|\bpython3?\s+-c\b|\bnode\s+-e\b|\bperl\s+-e\b"
    ))
    .find(text) else {
        return false;
    };
    let rest = &text[m.end..];
    // an interpreter one-liner that opens a file reads it as data; a shell that sources it runs it
    let shell_form = !rx!(r"^(?:python3?|node|perl)\b").is_match(m.as_str().trim());
    var_names(rest).iter().any(|n| tv.contains(n)) || (shell_form && files.iter().any(|(f, _)| mentions_file(rest, f)))
}

/// A tainted value handed to a command that runs what it is given: the program `timeout` or
/// `nohup` starts, the command line of `watch`, `ssh` or `su -c`, a variable setting for `env`,
/// the statement of a database client.
fn handed_to_runner(text: &str, tv: &TMap) -> bool {
    let live = |n: &str| tv.get(n).map(|t| !t.is_empty()).unwrap_or(false);
    if !["watch", "timeout", "nohup", "nice", "setsid", "stdbuf", "exec", "command", "time", "env", "ssh", "su", "psql", "mysql", "sqlite3"].iter().any(|w| text.contains(w)) {
        return false;
    }
    let first = rx!(concat!(
        r#"(?:^|[;&|]\s*|\$\(\s*|\bthen\s+|\bdo\s+)(?:sudo\s+)?(?:watch|timeout|nohup|nice|setsid|stdbuf|exec|command|time|env)\s+"#,
        r#"(?:-\S+\s+|\d+[smhd]?\s+|[A-Za-z_]\w*=\S*\s+)*"?\$\{?([A-Za-z_]\w*)\}?"#
    ))
    .find_all(text)
    .iter()
    .any(|m| m.get(1).map(live).unwrap_or(false));
    let after = |m: Option<crate::rx::M>| m.map(|m| var_names(&text[m.end..]).iter().any(|n| live(n))).unwrap_or(false);
    first
        || after(rx!(r"(?:^|[;&|]\s*)ssh\s+(?:-\S+\s+)*\S+\s").find(text))
        || after(rx!(r"(?:^|[;&|]\s*)(?:sudo\s+)?su\s[^|;&]*\s-c\s").find(text))
        || after(rx!(r"(?:^|[;&|]\s*)(?:psql|mysql|sqlite3)\s(?:[^|;&]*\s)?-(?:c|e)\s").find(text))
}

fn command_position(text: &str, tv: &TMap) -> bool {
    rx!(r#"^\s*"?\$\{?([A-Za-z_]\w*)\}?"?(?:\s|$)"#).find(text).and_then(|m| m.get(1)).map(|v| tv.contains(v)).unwrap_or(false)
}

/// Which tracked files a line could mention, found by the words on the line instead of one
/// search per file: a script that tracks hundreds of files would otherwise search for each of
/// them on every line.
#[derive(Default)]
struct Lookup {
    /// the map the index was built for (its address), its count and its last name
    map: usize,
    mark: (usize, String),
    by_word: std::collections::HashMap<String, Vec<usize>>,
    always: Vec<usize>,
}

impl Lookup {
    fn candidates(&mut self, files: &TMap, text: &str) -> Vec<usize> {
        let n = files.items.len();
        if n <= 8 {
            return (0..n).collect();
        }
        // files are only added at the end or taken out one at a time, so the count and the last
        // name together say whether the set changed
        let last = &files.items[n - 1].0;
        let map = files as *const TMap as usize;
        if self.map != map {
            // another map: nothing placed so far applies to it
            self.map = map;
            self.mark = (0, String::new());
        }
        if self.mark.0 != n || self.mark.1 != *last {
            // names added at the end since the last look: only those need placing
            let from = if self.mark.0 > 0 && n > self.mark.0 && files.items[self.mark.0 - 1].0 == self.mark.1 {
                self.mark.0
            } else {
                self.by_word.clear();
                self.always.clear();
                0
            };
            self.mark = (n, last.clone());
            for (i, (name, _)) in files.items.iter().enumerate().skip(from) {
                match runs_of(name).max_by_key(|w| w.len()) {
                    Some(w) if !name.ends_with('/') => self.by_word.entry(w.to_string()).or_default().push(i),
                    _ => self.always.push(i),
                }
            }
        }
        let mut out: Vec<usize> = self.always.iter().copied().filter(|&i| i < n).collect();
        for w in runs_of(text) {
            if let Some(ix) = self.by_word.get(w) {
                out.extend(ix.iter().filter(|&&i| i < n));
            }
        }
        out.sort_unstable();
        out.dedup();
        out
    }
}

fn line_taints(host: &mut dyn Host, text: &str, ln: usize, tv: &TMap, files: &TMap, look: &mut Lookup, file: &str) -> (Vec<Taint>, Vec<Taint>) {
    let direct = host.expr_taints(text, ln);
    let mut via_var = Vec::new();
    for name in var_names(text) {
        if let Some(ts) = tv.get(&name) {
            via_var.extend(ts.iter().map(|t| t.then(format!("read from shell variable ${name}"), file, ln)));
        }
    }
    // `grep -v -F -f seen.txt ids.txt > new.txt`: the pattern file decides which lines of the
    // other input come through, and none of its own text does
    let sifted;
    let text: &str = if text.contains("grep") && rx!(r"\bgrep\b[^|;&)]*?\s(?:-\w*f|--file)[= ]").is_match(text) {
        sifted = rx!(r#"(\bgrep\b[^|;&)]*?\s(?:-\w*f|--file)[= ]\s*)"?[\w./${}-]+"?"#).replace_all(text, |m| {
            let lead = m.get(1).unwrap_or("");
            // `-e -f x`, `-ef x` and `-- -f x` make `-f` or `x` something other than a pattern file
            if rx!(r"\s-\w*e\w*\s|\s--\s|\s-\w*e\w*f[= ]\s*$").is_match(lead) {
                m.as_str().to_string()
            } else {
                lead.to_string()
            }
        });
        &sifted
    } else {
        text
    };
    for i in look.candidates(files, text) {
        let (fname, ts) = &files.items[i];
        // a folder (name ending in `/`) taints every path under it
        if mentions_file(text, fname) || (fname.len() > 2 && (fname.ends_with('/') || fname.ends_with("/*")) && text.contains(fname.as_str())) {
            via_var.extend(ts.iter().map(|t| t.then(format!("read back from file {fname}"), file, ln)));
        }
    }
    via_var.extend(host.runtime_taints(text, ln));
    (direct, via_var)
}

/// What reading a script works out before it knows what is tainted: its logical lines, the
/// variables it names, whether it starts an agent with its checks off, and (when first needed)
/// the variables its comparisons pin. A script file called from many places is read many times.
pub struct Prepared {
    lines: Vec<(usize, String)>,
    names: Vec<String>,
    unsafe_flags: bool,
    pins: std::sync::OnceLock<Vec<Vec<(String, bool)>>>,
}

pub fn prepare(script: &str) -> Prepared {
    Prepared { lines: logical_lines(script), names: var_names(script), unsafe_flags: specs::cli_unsafe(script), pins: std::sync::OnceLock::new() }
}

/// Follow tainted text through one script.
///
/// `env`: tainted variables visible to the script. `line_of`: file line of the script's n-th line.
pub fn analyze(
    script: &str,
    line_of: &dyn Fn(usize) -> usize,
    env: &TMap,
    host: &mut dyn Host,
    file: &str,
    files_in: &TMap,
) -> ScriptResult {
    analyze_prepared(script, &prepare(script), line_of, env, host, file, files_in)
}

/// `analyze`, with what `prepare` found in the script.
pub fn analyze_prepared(
    script: &str,
    prep: &Prepared,
    line_of: &dyn Fn(usize) -> usize,
    env: &TMap,
    host: &mut dyn Host,
    file: &str,
    files_in: &TMap,
) -> ScriptResult {
    let mut files: TMap = files_in.clone();
    let mut res = analyze_into(script, prep, line_of, env, host, file, &mut files, false);
    res.files = files;
    res
}

/// `analyze`, writing what the script leaves in files straight into `files` (which it only adds
/// to or replaces in), with `files` in the result left empty: a job of many steps does not copy
/// every file it tracks at each of them.
pub fn analyze_in_place(script: &str, line_of: &dyn Fn(usize) -> usize, env: &TMap, host: &mut dyn Host, file: &str, files: &mut TMap) -> ScriptResult {
    analyze_into(script, &prepare(script), line_of, env, host, file, files, true)
}

/// Forget the index of files kept between scripts: a new job starts a new files map.
pub fn new_files_map() {
    LOOKUP.with(|l| *l.borrow_mut() = Lookup::default());
}

#[allow(clippy::too_many_arguments)]
fn analyze_into(
    script: &str,
    prep: &Prepared,
    line_of: &dyn Fn(usize) -> usize,
    env: &TMap,
    host: &mut dyn Host,
    file: &str,
    files: &mut TMap,
    keep_index: bool,
) -> ScriptResult {
    let _prof = crate::prof::phase("shell_analyze");
    let mut res = ScriptResult::default();
    let mut tv: TMap = OMap::new();
    for (k, v) in env.iter() {
        if !v.is_empty() {
            tv.insert(k.clone(), v.clone());
        }
    }
    let lines = &prep.lines;
    // in place, the index of the files map outlives the script: the steps of a job that tracks
    // many files each read the same map, and placing every name again at each of them costs
    // their number times the steps (a script run from this one finds the index taken and builds
    // its own; each job starts afresh, see `new_files_map`)
    let mut look = if keep_index { LOOKUP.with(|l| std::mem::take(&mut *l.borrow_mut())) } else { Lookup::default() };
    // Everything tainted the script mentions anywhere: the fallback input of an agent whose own
    // line shows no tainted text (prompt built in a heredoc, a file, or an earlier variable).
    let anywhere = {
        let direct = host.expr_taints(script, line_of(0));
        let empty: Vec<Taint> = Vec::new();
        let mut groups: Vec<&[Taint]> = vec![&direct];
        for n in &prep.names {
            groups.push(env.get(n).unwrap_or(&empty));
        }
        merge(groups)
    };
    let unsafe_flags = prep.unsafe_flags;
    // Text fetched at run time on the lines read so far.
    let mut fetched: Vec<Taint> = Vec::new();

    // Delimiter of the heredoc whose body is being read: its lines are text, not commands.
    let mut heredoc: Option<String> = None;
    // A double-quoted string opened on an earlier line is still open.
    let mut in_string = false;
    let mut string_lines = 0usize;
    // The variable a string left open on an earlier line is being assigned to.
    let mut open_var: Option<String> = None;
    // The `if`, `case`, loop and `|| { }` blocks the line being read sits inside; true for a
    // block's alternative part (after `else`, in a `case` branch, in `|| { }`), where a value
    // given to a variable is one of several it may end up with.
    let mut blocks: Vec<bool> = Vec::new();
    // variables the script has compared with a fixed list: no one's choice of text where that held
    // worked out only once some variable holds outside text: most scripts never get there
    let mut pins: Option<&Vec<Vec<(String, bool)>>> = None;

    for (idx, (offset, text)) in lines.iter().enumerate() {
        let stripped = text.trim();
        let in_body = match &heredoc {
            Some(d) if stripped == d => {
                heredoc = None;
                continue;
            }
            Some(_) => true,
            None => false,
        };
        if !in_body && text.contains("<<") && !names_output(text) {
            if let Some(hm) = rx!(r#"(?<!<)<<-?(?!<)\s*['"]?([A-Za-z_]\w*)['"]?"#).find(text) {
                heredoc = hm.get(1).map(|d| d.to_string());
            }
        }
        if stripped.is_empty() || stripped.starts_with('#') {
            continue;
        }
        if !in_body && !in_string {
            // by the first word, so that the patterns only run on lines that open a block
            let first = stripped.split(|c: char| c.is_whitespace() || c == ';').next().unwrap_or("");
            if matches!(first, "fi" | "esac" | "done") || stripped.starts_with('}') {
                blocks.pop();
            }
            if matches!(first, "else" | "elif") {
                if let Some(top) = blocks.last_mut() {
                    *top = true;
                }
            }
            let opens = matches!(first, "if" | "for" | "while" | "until" | "case");
            let braces = stripped.ends_with('{') && (stripped.ends_with("|| {") || stripped.ends_with("&& {") || stripped.ends_with("||{") || stripped.ends_with("&&{"));
            // a block that closes on the line it opens is over already
            if (opens || braces) && !rx!(r"(?:^|[;\s])(?:fi|esac|done)\b").is_match(stripped) {
                if braces {
                    blocks.push(stripped.contains("||"));
                } else {
                    blocks.push(first == "case");
                }
            }
        }
        let mut set_aside: Vec<(String, Vec<Taint>)> = Vec::new();
        if pins.is_none() && tv.values().any(|ts| !ts.is_empty()) {
            pins = Some(prep.pins.get_or_init(|| crate::pins::pinned(lines)));
        }
        for (var, literal) in pins.map(|p| &p[idx][..]).unwrap_or(&[]) {
            // a number or a hash carries no text, but whoever wrote it still picks which one a
            // command that writes is pointed at
            if !literal
                && rx!(r"\bgh\s+(?:issue|pr|release|label|api|repo|workflow|run|secret|variable)\b|\bgit\s+(?:push|commit|tag|merge|checkout|branch|config|remote|apply|am)\b|\b(?:curl|wget|glab|az)\b")
                    .is_match(text)
            {
                continue;
            }
            if let Some(ts) = tv.get(var).cloned().filter(|ts| !ts.is_empty()) {
                tv.insert(var.clone(), Vec::new());
                set_aside.push((var.clone(), ts));
            }
        }
        let ln = line_of(*offset);
        let (direct, via_var) = line_taints(host, text, ln, &tv, &files, &mut look, file);
        let here = merge2(&direct, &via_var);
        let now = host.runtime_taints(text, ln);
        // What a later agent may pick up without naming it. Text caught in a variable is followed
        // by name instead, and text piped into a yes-or-no test goes nowhere.
        let caught = rx!(r"^\s*(?:export\s+|local\s+|readonly\s+|declare\s+(?:-\w+\s+)*)?[A-Za-z_]\w*=").is_match(text);
        let tested = text.contains('|') && rx!(r"\|\s*(?:grep\s+-\w*[qc]|wc\b)").is_match(text);
        if !now.is_empty() && !caught && !tested {
            fetched = merge2(&fetched, &now);
        }
        res.all_taints = merge2(&res.all_taints, &here);
        let mut body: Vec<Taint> = Vec::new();
        if let Some(hm) = (text.contains("<<") && !names_output(text)).then(|| rx!(r#"<<-?\s*(['"]?)([A-Za-z_]\w*)['"]?"#).find(text)).flatten() {
            let delim = hm.get(2).unwrap_or("");
            // a quoted delimiter (<<'EOF') keeps $VAR literal: only ${{ }} reaches the text
            let literal = !hm.get(1).unwrap_or("").is_empty();
            for (_, nxt) in lines.iter().skip(idx + 1).take(199) {
                if nxt.trim() == delim {
                    break;
                }
                let (d2, v2) = line_taints(host, nxt, ln, &tv, &files, &mut look, file);
                body = if literal { merge2(&body, &d2) } else { merge([&body[..], &d2[..], &v2[..]]) };
            }
        }

        // a line that begins inside a string opened on an earlier line is text, not a command
        let textual = in_body || in_string;
        let was_in_string = in_string;
        in_string = quote_open_after(text, in_string);
        // lines of a string being assigned to a variable (`prompt="...` over several lines):
        // what they mention is part of that variable
        if was_in_string && !in_body {
            if let (Some(var), false) = (&open_var, here.is_empty()) {
                let cur = tv.get(var).cloned().unwrap_or_default();
                tv.insert(var.clone(), merge2(&cur, &here));
            }
            if !in_string {
                open_var = None;
            }
        }
        // a string that stays open for this long is more likely a miscount than a string
        string_lines = if in_string { string_lines + 1 } else { 0 };
        if string_lines > 80 {
            in_string = false;
            string_lines = 0;
        }
        let cli = if textual { None } else { specs::cli_in(text) };
        let mut produced: Vec<Taint> = Vec::new();
        let mut printed: Vec<Taint> = Vec::new();
        let mut agentish = false;
        if let Some(cli) = &cli {
            let fed = if here.is_empty() { merge2(&anywhere, &fetched) } else { here.clone() };
            produced = fed.iter().map(|t| host.agent_hop(t, cli, ln)).collect();
            res.agents.push(AgentCall {
                cli: cli.clone(),
                line: ln,
                taints: fed,
                same_line: !here.is_empty(),
                unsafe_flags,
                tools: true,
                file: None,
                what: None,
            });
            agentish = true;
        } else if !textual && specs::model_api_in(text) {
            // a request body that runs on over the next lines (`-d "{` ... `}"`) is part of the call
            let mut rest: Vec<Taint> = Vec::new();
            let mut open = quote_open_after(text, false);
            for (_, nxt) in lines.iter().skip(idx + 1).take(80) {
                if !open {
                    break;
                }
                let (d2, v2) = line_taints(host, nxt, ln, &tv, &files, &mut look, file);
                rest = merge([&rest[..], &d2[..], &v2[..]]);
                open = quote_open_after(nxt, open);
            }
            let fed = merge([&here[..], &body[..], &rest[..]]);
            produced = fed.iter().map(|t| host.agent_hop(t, "a model API", ln)).collect();
            res.agents.push(AgentCall {
                cli: "a model API".to_string(),
                line: ln,
                taints: fed,
                same_line: true,
                unsafe_flags: false,
                tools: false,
                file: None,
                what: None,
            });
            agentish = true;
        } else if let Some(nested) = inline_code(text, &lines, idx).and_then(|(code, ext)| host.inline(&code, ext, ln, &tv, &merge2(&here, &body))).or_else(|| host.call(text, ln, &tv, files, &here)) {
            res.agents.extend(nested.agents);
            res.sinks.extend(nested.sinks);
            for (k, v) in nested.outputs.iter() {
                let cur = res.outputs.get(k).cloned().unwrap_or_default();
                res.outputs.insert(k.clone(), merge2(&cur, v));
            }
            for (k, v) in nested.env_writes.iter() {
                let cur = res.env_writes.get(k).cloned().unwrap_or_default();
                res.env_writes.insert(k.clone(), merge2(&cur, v));
                tv.insert(k.clone(), v.clone());
            }
            if !nested.produced.is_empty() {
                produced = nested.produced;
                agentish = true;
            }
            printed = nested.printed;
        }
        if agentish {
            let mut targets = redirect_targets(text);
            targets.extend(output_flag_targets(text));
            for target in targets {
                if ordinary_file(&target) {
                    files.insert(target, produced.clone());
                }
            }
        }

        // `cp answer.txt out/raw.txt`: the copy holds what the file held
        if !agentish && !via_var.is_empty() && (text.contains("cp ") || text.contains("mv ")) {
            if let Some(m) = rx!(r#"^\s*(?:cp|mv)\s+(?:-\w+\s+)*.*\s"?([\w./${}-]+)"?\s*$"#).find(text) {
                let target = m.get(1).unwrap_or("").to_string();
                if ordinary_file(&target) {
                    let copied: Vec<Taint> = via_var.iter().map(|t| t.then(format!("copied to file {target}"), file, ln)).collect();
                    let cur = files.get(&target).cloned().unwrap_or_default();
                    files.insert(target, merge2(&cur, &copied));
                }
            }
        }

        if !agentish && (!here.is_empty() || !body.is_empty()) {
            for target in redirect_targets(text) {
                if ordinary_file(&target) {
                    let written: Vec<Taint> =
                        merge2(&here, &body).iter().map(|t| t.then(format!("written to file {target}"), file, ln)).collect();
                    let cur = files.get(&target).cloned().unwrap_or_default();
                    files.insert(target, merge2(&cur, &written));
                }
            }
        }

        // `tool --input raw.json --output clean.json`: what is made from tainted text still holds it
        if !agentish && !via_var.is_empty() && text.contains("--out") {
            for m in rx!(r#"--out(?:put)?(?:-file)?[= ]"?([\w./${}-]+)"?"#).find_all(text) {
                let target = m.get(1).unwrap_or("").to_string();
                if ordinary_file(&target) && (target.contains('.') || target.contains('/') || target.contains('$')) && !mentions_file(&text[..m.start], &target) {
                    let written: Vec<Taint> = via_var.iter().map(|t| t.then(format!("written to file {target}"), file, ln)).collect();
                    let cur = files.get(&target).cloned().unwrap_or_default();
                    files.insert(target, merge2(&cur, &written));
                }
            }
        }

        // `{ echo "$TITLE"; cat notes.md; } > prompt.md`: what the group prints lands in the file
        if !agentish && (stripped.starts_with('}') || stripped.starts_with(')')) && text.contains('>') {
            let targets: Vec<String> = redirect_targets(text).into_iter().filter(|t| ordinary_file(t)).collect();
            if !targets.is_empty() {
                let opener = if stripped.starts_with('}') { '{' } else { '(' };
                let open = group_start(&lines, idx, opener, 120);
                let mut inner: Vec<Taint> = Vec::new();
                for (_, l) in lines.iter().take(idx).skip(open.map(|j| j + 1).unwrap_or(idx)) {
                    let (d2, v2) = line_taints(host, l, ln, &tv, &files, &mut look, file);
                    inner = merge([&inner[..], &d2[..], &v2[..]]);
                }
                if !inner.is_empty() {
                    for target in targets {
                        let written: Vec<Taint> = inner.iter().map(|t| t.then(format!("written to file {target}"), file, ln)).collect();
                        let cur = files.get(&target).cloned().unwrap_or_default();
                        files.insert(target, merge2(&cur, &written));
                    }
                }
            }
        }

        if let Some(m) = text
            .contains('=')
            .then(|| rx!(r"(?s)^\s*(?:export\s+|local\s+|readonly\s+|declare\s+(?:-\w+\s+)*)?([A-Za-z_]\w*)=(.*)$").find(text))
            .flatten()
        {
            let (var, rhs) = (m.get(1).unwrap_or(""), m.get(2).unwrap_or(""));
            if !was_in_string && in_string && !in_body {
                open_var = Some(var.to_string());
            }
            if !command_only(rhs) {
                if agentish {
                    tv.insert(var, produced.clone());
                } else if !printed.is_empty() {
                    tv.insert(var, printed.clone());
                } else {
                    let (rd, rv) = line_taints(host, rhs, ln, &tv, &files, &mut look, file);
                    // a command that answers with its own data drops the taint, unless it is the fetch itself
                    let rhs_t = if passes_text(rhs) { merge2(&rd, &rv) } else { host.runtime_taints(rhs, ln) };
                    // a fixed value given in one branch (`else BODY="nothing today"`) leaves the
                    // other branch's text in place: one of the two is what the variable holds
                    let fallback = blocks.last() == Some(&true) && !rhs.contains("$(") && !rhs.contains('`') && tv.contains(var);
                    if rhs_t.is_empty() {
                        if !fallback {
                            tv.remove(var);
                        }
                    } else {
                        tv.insert(var, rhs_t);
                    }
                }
            }
        }

        // outputs and env files
        let (to_output, to_env) = (text.contains("GITHUB_OUTPUT"), text.contains("GITHUB_ENV"));
        if to_output || to_env {
            let om = rx!(r#"(?:echo|printf)\s+(?:-\w+\s+)*["']?([A-Za-z_][\w-]*)(=|<<)"#).find(text);
            let mut entry: Option<(String, Vec<Taint>)> = None;
            if let Some(om) = om {
                let (name, form) = (om.get(1).unwrap_or(""), om.get(2).unwrap_or(""));
                let mut ts = here.clone();
                if form == "<<" {
                    for (_, nxt) in lines.iter().skip(idx + 1).take(11) {
                        let (d2, v2) = line_taints(host, nxt, ln, &tv, &files, &mut look, file);
                        ts = merge([&ts[..], &d2[..], &v2[..]]);
                        if !nxt.contains("GITHUB_OUTPUT") && !nxt.contains("GITHUB_ENV") && nxt.contains('}') {
                            break;
                        }
                    }
                }
                if !ts.is_empty() {
                    entry = Some((name.to_string(), ts));
                }
            } else if !here.is_empty() {
                entry = Some(("*".to_string(), here.clone()));
            }
            let mut entries: Vec<(String, Vec<Taint>)> = entry.into_iter().collect();
            // `{ echo "name<<EOF"; echo "$VALUE"; echo "EOF"; } >> "$GITHUB_OUTPUT"`: the names are inside the group
            if stripped.starts_with('}') {
                let open = group_start(&lines, idx, '{', 60);
                let mut name: Option<(String, bool)> = None;
                for (_, inner) in lines.iter().take(idx).skip(open.map(|j| j + 1).unwrap_or(idx)) {
                    let (d2, v2) = line_taints(host, inner, ln, &tv, &files, &mut look, file);
                    let ts = merge2(&d2, &v2);
                    if let Some(om) = rx!(r#"(?:echo|printf)\s+(?:-\w+\s+)*["']?([A-Za-z_][\w-]*)(=|<<)"#).find(inner) {
                        let n = om.get(1).unwrap_or("").to_string();
                        let multi = om.get(2) == Some("<<");
                        if !ts.is_empty() {
                            entries.push((n.clone(), ts));
                        }
                        name = multi.then_some((n, true));
                    } else if let (Some((n, _)), false) = (&name, ts.is_empty()) {
                        entries.push((n.clone(), ts));
                    }
                }
            }
            for (name, ts) in entries {
                let target = if to_output { &mut res.outputs } else { &mut res.env_writes };
                let cur = target.get(&name).cloned().unwrap_or_default();
                target.insert(name, merge2(&cur, &ts));
            }
            if to_env && !here.is_empty() {
                res.sinks.push(Sink {
                    kind: "env-injection",
                    line: ln,
                    detail: "written to $GITHUB_ENV, which sets variables for every later step".into(),
                    taints: here.clone(),
                    file: None,
                });
            }
        }

        // sinks
        if !direct.is_empty() && !agentish {
            res.sinks.push(Sink {
                kind: "shell-injection",
                line: ln,
                detail: "pasted into the script text by ${{ }} before the shell runs it".into(),
                taints: direct.clone(),
                file: None,
            });
        }
        if !via_var.is_empty() && !agentish && !textual {
            // a long program in single quotes (a jq filter, an awk script) is data for the command
            let bare;
            let text: &str = if text.len() > 200 && text.contains('\'') {
                bare = rx!(r"'[^']{80,}'").replace_all(text, |_| "''".to_string());
                &bare
            } else {
                text
            };
            let found: Option<(&'static str, &str)> = if runs_tainted(text, &tv, &files) || command_position(text, &tv) || handed_to_runner(text, &tv) {
                Some(("shell-exec", "run as a command"))
            } else if let Some(own) = host.write_sink(text) {
                Some(own)
            } else if rx!(r"\bgh\s+(?:issue|pr)\s+(?:comment|review)\b|\bgh\s+api\b[^\n]*/comments\b").is_match(text)
                || (rx!(r"\bgh\s+api\b[^\n]*/pulls/[^\s/]+/reviews\b").is_match(text) && !rx!(r"APPROVE|REQUEST_CHANGES").is_match(text))
            {
                Some(("comment", "posted as a comment"))
            } else if rx!(concat!(
                r"\bgh\s+(?:issue|pr)\s+(?:edit|close|reopen|merge|create|delete|lock|transfer|ready|develop)\b",
                r"|\bgh\s+(?:release|label|secret|variable|repo|workflow|run|cache)\s+\w+",
                r"|\bgh\s+api\b"
            ))
            .is_match(text)
            {
                Some(("github-write", "passed to a `gh` command that changes the repository"))
            } else if rx!(r"\bgit\s+apply\b|\bgit\s+am\b|\bpatch\s+(?:-\w+\s+)*-p\d").is_match(text) {
                Some(("git-write", "applied to the checkout as a patch"))
            } else if rx!(r"\bgit\s+(?:push|commit|tag|merge|checkout\s+-b|branch|config|remote)\b").is_match(text) {
                Some(("git-write", "passed to a git command that writes"))
            } else if rx!(r"\b(?:curl|wget)\b").is_match(text) {
                Some(("network", "sent in a network request"))
            } else {
                None
            };
            if let Some((kind, detail)) = found {
                res.sinks.push(Sink { kind, line: ln, detail: detail.into(), taints: via_var.clone(), file: None });
            }
        }
        for (var, ts) in set_aside {
            if tv.get(&var).map(|cur| cur.is_empty()).unwrap_or(false) {
                tv.insert(var, ts);
            }
        }
    }
    if keep_index {
        LOOKUP.with(|l| *l.borrow_mut() = look);
    }
    res
}

thread_local! {
    static LOOKUP: std::cell::RefCell<Lookup> = std::cell::RefCell::new(Lookup::default());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Hop;

    struct Plain;
    impl Host for Plain {
        fn expr_taints(&mut self, _: &str, _: usize) -> Vec<Taint> {
            Vec::new()
        }
        fn agent_hop(&mut self, t: &Taint, _: &str, line: usize) -> Taint {
            t.then_agent("agent", "w.yml", line)
        }
    }

    fn t(via: bool) -> Taint {
        Taint {
            source: "github.event.issue.body".into(),
            events: ["issues".to_string()].into_iter().collect(),
            hops: vec![Hop { text: "src".into(), file: "w.yml".into(), line: 1 }],
            via_agent: via,
            guard: None,
        }
    }

    fn run(script: &str, var: &str, via: bool) -> ScriptResult {
        let mut env: TMap = OMap::new();
        env.insert(var, vec![t(via)]);
        analyze(script, &|off| off + 1, &env, &mut Plain, "w.yml", &OMap::new())
    }

    #[test]
    fn tracks_agent_output_through_variable_and_file() {
        let res = run("claude -p \"$BODY\" > out.txt\nANSWER=$(cat out.txt)\neval \"$ANSWER\"\n", "BODY", false);
        assert_eq!(res.agents.iter().map(|a| a.cli.as_str()).collect::<Vec<_>>(), ["claude"]);
        assert_eq!(res.sinks.iter().map(|s| (s.kind, s.line)).collect::<Vec<_>>(), [("shell-exec", 3)]);
        assert!(res.sinks[0].taints.iter().all(|t| t.via_agent));
    }

    #[test]
    fn clean_reassignment_drops_taint() {
        let res = run("X=\"$BODY\"\nX=safe\nbash -c \"$X\"\n", "BODY", true);
        assert!(res.sinks.is_empty());
    }

    #[test]
    fn classifies_write_and_comment() {
        let res = run("gh issue edit 1 --add-label \"$L\"\ngh issue comment 1 --body \"$L\"\n", "L", true);
        assert_eq!(res.sinks.iter().map(|s| s.kind).collect::<Vec<_>>(), ["github-write", "comment"]);
    }

    #[test]
    fn api_lookup_result_is_not_the_attackers_text() {
        let res = run(
            "N=$(gh pr list --head \"$BRANCH\" --json number --jq \".[0].number\")\necho \"n=$N\" >> $GITHUB_OUTPUT\n",
            "BRANCH",
            false,
        );
        assert!(res.outputs.is_empty());
        let res = run("T=$(echo \"$BRANCH\" | tr a-z A-Z)\necho \"t=$T\" >> $GITHUB_OUTPUT\n", "BRANCH", false);
        assert_eq!(res.outputs.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(), ["t"]);
    }
}
