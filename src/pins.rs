//! Where a shell variable is known to hold one of a fixed set of values.
//!
//! A model's answer, or an outsider's text, that the script compares for equality with literals
//! it wrote itself (`case "$label" in bug|docs)`, `[[ "$x" == "yes" ]]`, a loop over an array of
//! literals that sets a flag) is no longer the attacker's choice of text inside the part of the
//! script that only runs when the comparison held. A value matched against an anchored pattern
//! of digits or hexadecimal digits (a number, a commit hash) cannot carry text either, though
//! whoever wrote it still picks which number: such a pin is marked as not literal, and the
//! reader keeps following it into commands that write.
//!
//! Everything here errs towards "not checked": a form that is not recognised changes nothing,
//! and so does a script whose blocks or quotes do not add up.

use crate::rx;

/// A pattern only digits or hexadecimal digits can match, anchored at both ends.
fn harmless_pattern(p: &str) -> bool {
    let Some(inner) = p.strip_prefix('^').and_then(|s| s.strip_suffix('$')) else { return false };
    !inner.is_empty()
        && rx!(r"^(?:(?:\[(?:0-9|1-9|0-9a-f|a-f0-9|0-9a-fA-F|0-9A-Fa-f|a-fA-F0-9|A-Fa-f0-9|0-9A-F|A-F0-9)\]|[0-9])(?:[+*?]|\{\d+(?:,\d*)?\})?)+$").is_match(inner)
}

fn var_of(piece: &str) -> Option<(&str, bool)> {
    let p = piece.trim();
    rx!(r#"^"?\$\{?([A-Za-z_]\w*)\}?"?$"#).find(p).and_then(|m| m.get(1)).map(|v| (v, p.starts_with('"')))
}

/// The line with the contents of its quoted strings removed.
fn strip_quoted(t: &str) -> String {
    rx!(r#""(?:[^"\\]|\\.)*"|'[^']*'"#).replace_all(t, |_| "\"\"".to_string())
}

fn is_word(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// Does the line give `var` a value, in any of the ways a shell can: `var=`, `var+=`, `var[0]=`,
/// `read var`, `for var in`, `printf -v var`, `mapfile var`, `declare var`, `${var:=x}`?
fn sets(t: &str, var: &str) -> bool {
    let b = t.as_bytes();
    let (mut from, mut dq, mut sq) = (0usize, false, false);
    let mut quoted = vec![false; b.len()];
    for (i, c) in b.iter().enumerate() {
        match c {
            b'"' if !sq && (i == 0 || b[i - 1] != b'\\') => dq = !dq,
            b'\'' if !dq => sq = !sq,
            _ => {}
        }
        quoted[i] = dq || sq;
    }
    while let Some(at) = t[from..].find(var) {
        let (s, e) = (from + at, from + at + var.len());
        from = e;
        if (s > 0 && is_word(b[s - 1])) || (e < b.len() && is_word(b[e])) {
            continue;
        }
        let rest = &t[e..];
        let read = s > 0 && (b[s - 1] == b'$' || (s > 1 && b[s - 1] == b'{' && b[s - 2] == b'$') || matches!(b[s - 1], b'#' | b'!'));
        if read {
            // `${var:=default}` and `${var=default}` assign as they read
            if s > 1 && b[s - 1] == b'{' && (rest.starts_with(":=") || (rest.starts_with('=') && !rest.starts_with("=="))) {
                return true;
            }
            continue;
        }
        // the command this word belongs to
        let seg = t[..s].rsplit(|c| matches!(c, ';' | '|' | '&' | '(')).next().unwrap_or("").trim_start();
        let seg = ["then ", "do ", "else "].iter().find_map(|p| seg.strip_prefix(p)).unwrap_or(seg);
        let cmd = seg.split_whitespace().next().unwrap_or("");
        let names_target = matches!(cmd, "read" | "for" | "select" | "printf" | "mapfile" | "readarray" | "declare" | "local" | "typeset" | "export" | "readonly" | "unset" | "getopts" | "let" | "IFS=,") || seg.contains(" read ");
        if quoted[s] {
            // `printf -v "var"`, `read -r "var"`: the name in quotes of its own
            if names_target && b[s - 1] == b'"' && rest.starts_with('"') {
                return true;
            }
            continue;
        }
        if (rest.starts_with('=') && !rest.starts_with("==")) || rest.starts_with("+=") || rest.starts_with('[') {
            return true;
        }
        if names_target {
            return true;
        }
    }
    false
}

/// What a condition says about one variable when it holds (`positive`) or fails (`!positive`):
/// (variable, positive, literal). `literal`: compared with fixed strings, not with a pattern.
fn pinned_by(cond: &str, flags: &[(String, String)]) -> Option<(String, bool, bool)> {
    let mut c = cond.trim();
    let mut negated = false;
    if let Some(rest) = c.strip_prefix('!') {
        negated = true;
        c = rest.trim();
    }
    // a flag set only where the variable matched a literal: `if [[ "$ok" == "true" ]]`, `if $ok`
    let bare = c.trim_start_matches('[').trim_end_matches(']').trim();
    if let Some(m) = rx!(r#"^"?\$\{?([A-Za-z_]\w*)\}?"?(?:\s*(==|=|!=|-eq|-ne)\s*"?'?(true|false|1|0|yes|no)'?"?)?$"#).find(bare) {
        let name = m.get(1).unwrap_or("");
        if let Some((_, var)) = flags.iter().find(|(f, _)| f == name) {
            let op = m.get(2).unwrap_or("==");
            let val = m.get(3).unwrap_or("true");
            let truthy = matches!(val, "true" | "1" | "yes");
            let holds = (op == "==" || op == "=" || op == "-eq") == truthy;
            return Some((var.clone(), holds != negated, true));
        }
    }
    // one bracket pair, or one per comparison: both read the same once the brackets are gone
    let single = !c.starts_with("[[");
    let flat = rx!(r"\]\]?\s*(\|\||&&)\s*\[\[?").replace_all(c, |m| format!(" {} ", m.get(1).unwrap_or("")));
    let flat = flat.trim();
    let inner = flat.strip_prefix("[[").and_then(|s| s.strip_suffix("]]")).or_else(|| flat.strip_prefix('[').and_then(|s| s.strip_suffix(']')))?.trim();
    let (joiner, positive) = if inner.contains("||") && !inner.contains("&&") {
        ("||", true)
    } else if inner.contains("&&") && !inner.contains("||") {
        ("&&", false)
    } else if !inner.contains("||") && !inner.contains("&&") {
        ("||", !rx!(r"\s!=\s").is_match(inner))
    } else {
        return None;
    };
    let mut var: Option<String> = None;
    let mut literal = true;
    for piece in inner.split(joiner) {
        let piece = piece.trim();
        let (lhs, ok) = if let Some(m) = rx!(concat!(r#"^(\S+)\s*(==|=|!=)\s*("#, r#"(?:"[^"$`\\]*"|'[^']*'|[\w./:@+-]+)"#, r")$")).find(piece) {
            let eq = m.get(2) != Some("!=");
            (m.get(1).unwrap_or(""), eq == positive)
        } else if let Some(m) = rx!(r"^(\S+)\s*=~\s*(\S+)$").find(piece) {
            literal = false;
            (m.get(1).unwrap_or(""), positive && !single && harmless_pattern(m.get(2).unwrap_or("")))
        } else {
            return None;
        };
        if !ok {
            return None;
        }
        let (v, quoted) = var_of(lhs)?;
        // unquoted inside `[ ]` the value is split into words, and `x -o y` passes any test
        if single && !quoted {
            return None;
        }
        match &var {
            Some(prev) if prev != v => return None,
            _ => var = Some(v.to_string()),
        }
    }
    var.map(|v| (v, positive != negated, literal))
}

fn first_word(t: &str) -> &str {
    t.split(|c: char| c.is_whitespace() || c == ';').next().unwrap_or("")
}

/// Does this line end the run of the script? Only a plain `exit`, alone or after other plain
/// commands: one behind `&&`, `||` or `&` may not run. `ret`: a `return` counts (inside a
/// function); `turn`: so do `continue` and `break` (inside a loop).
fn leaves(t: &str, ret: bool, turn: bool) -> bool {
    let t = strip_quoted(t.trim());
    if t.contains('&') || t.contains("||") {
        return false;
    }
    t.split(';').any(|seg| {
        let seg = seg.trim().trim_start_matches('{').trim();
        let seg = seg.strip_prefix("then ").unwrap_or(seg).trim();
        let w = seg.split_whitespace().next().unwrap_or("");
        w == "exit" || (ret && w == "return") || (turn && matches!(w, "continue" | "break"))
    })
}

/// Arrays whose every element is a literal the script wrote: `names=("a" "b")`, over one line
/// or several, and that nothing else in the script touches.
fn literal_arrays(lines: &[(usize, String)]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let t = lines[i].1.trim();
        if let Some(m) = rx!(r"^(?:local\s+|readonly\s+|declare\s+(?:-\w+\s+)*)?([A-Za-z_]\w*)=\((.*)$").find(t) {
            let name = m.get(1).unwrap_or("").to_string();
            let mut body = m.get(2).unwrap_or("").to_string();
            let mut j = i;
            while !body.trim_end().ends_with(')') && j + 1 < lines.len() && j < i + 200 {
                j += 1;
                body.push(' ');
                body.push_str(lines[j].1.trim());
            }
            let body = body.trim_end().trim_end_matches(')');
            let words = rx!(r#""[^"]*"|'[^']*'|\S+"#).find_all(body);
            if !words.is_empty() && words.iter().all(|w| rx!(concat!("^", r#"(?:"[^"$`\\]*"|'[^']*'|[\w./:@+-]+)"#, "$")).is_match(w.as_str())) {
                out.push(name);
            }
            i = j;
        }
        i += 1;
    }
    out.retain(|name| lines.iter().filter(|(_, l)| sets(l, name)).count() == 1);
    out
}

/// For each line, the variables that hold a checked value there, and whether the check was
/// against literals (true) or a pattern of digits (false).
pub fn pinned(lines: &[(usize, String)]) -> Vec<Vec<(String, bool)>> {
    let n = lines.len();
    let mut out: Vec<Vec<(String, bool)>> = vec![Vec::new(); n];
    // cheap way out: nothing below can apply to a script without a comparison
    if !lines.iter().any(|(_, l)| l.contains("case ") || l.contains("==") || l.contains("=~") || l.contains(" = ") || l.contains("!=")) {
        return out;
    }
    // and most scripts with comparisons have none of the kind that pins anything: look for one
    // line that could, before working out the blocks
    let could = lines.iter().any(|(_, l)| {
        let t = l.trim();
        if t.starts_with("case ") {
            return rx!(r#"^case\s+"?\$\{?[A-Za-z_]\w*\}?"?\s+in\b"#).is_match(t);
        }
        if t.starts_with("for ") {
            return t.contains("[@]}");
        }
        if let Some(rest) = t.strip_prefix("if ") {
            let cond = rest.split_once("; then").map(|(c, _)| c).unwrap_or(rest).trim_end_matches(';').trim();
            return pinned_by(cond, &[]).is_some();
        }
        if t.starts_with("[[") {
            return t.find("]] ||").map(|at| pinned_by(&t[..at + 2], &[]).is_some()).unwrap_or(false);
        }
        false
    });
    if !could {
        return out;
    }
    // block structure: for every line that opens a block, the line that closes it, and for an
    // `if`, where its first `else` or `elif` is
    let mut close: Vec<Option<usize>> = vec![None; n];
    let mut alt: Vec<Option<usize>> = vec![None; n];
    let mut depth_of: Vec<usize> = vec![0; n];
    let mut in_func = vec![false; n];
    let mut in_loop = vec![false; n];
    let mut prev_code = String::new();
    let mut stack: Vec<(usize, u8)> = Vec::new(); // opening line; 1: a function body, 2: a loop
    let mut heredoc: Option<String> = None;
    let mut text_line = vec![false; n];
    let (mut in_string, mut string_lines) = (false, 0usize);
    for (i, (_, l)) in lines.iter().enumerate() {
        let t = l.trim();
        if let Some(d) = &heredoc {
            text_line[i] = true;
            if t == d {
                heredoc = None;
            }
            continue;
        }
        // a line that begins inside a string opened on an earlier line is text
        let was_open = in_string;
        in_string = crate::shell::quote_open_after(l, in_string);
        string_lines = if in_string { string_lines + 1 } else { 0 };
        if string_lines > 80 {
            return out;
        }
        if was_open {
            text_line[i] = true;
            continue;
        }
        if l.contains("<<") {
            if let Some(m) = rx!(r#"<<-?\s*\\?['"]?([A-Za-z_]\w*)['"]?"#).find(l) {
                heredoc = m.get(1).map(|d| d.to_string());
            }
        }
        // a subshell body, or a single-quoted string left open: not followed here
        let bare = strip_quoted(t);
        if (bare.ends_with('(') && !bare.ends_with("=(")) || bare.matches('\'').count() % 2 == 1 {
            return out;
        }
        let first = first_word(t);
        let closes = matches!(first, "fi" | "esac" | "done") || t.starts_with('}');
        if closes {
            match stack.pop() {
                Some((o, _)) => close[o] = Some(i),
                None => return out, // the blocks do not add up: not understood, so nothing is pinned
            }
        }
        if matches!(first, "else" | "elif") {
            if let Some(&(o, _)) = stack.last() {
                if alt[o].is_none() {
                    alt[o] = Some(i);
                }
            }
        }
        depth_of[i] = stack.len();
        in_func[i] = stack.iter().any(|(_, k)| *k == 1);
        in_loop[i] = stack.iter().any(|(_, k)| *k == 2);
        let opens = matches!(first, "if" | "for" | "while" | "until" | "case");
        let brace = t.ends_with('{');
        if (opens && !rx!(r"(?:^|[;\s])(?:fi|esac|done)\s*(?:$|[;#|&)])").is_match(t)) || (brace && !opens) {
            let func = brace && !opens && (rx!(r"^(?:function\s+[\w:.-]+|[\w:.-]+\s*\(\))").is_match(t) || (t == "{" && rx!(r"^[\w:.-]+\s*\(\)$").is_match(&prev_code)));
            stack.push((i, if func { 1 } else if matches!(first, "for" | "while" | "until") { 2 } else { 0 }));
        }
        prev_code = t.to_string();
    }
    if !stack.is_empty() || heredoc.is_some() || in_string {
        return out;
    }
    let code = |k: usize| !text_line[k];
    // a variable a function gives a value to can change wherever that function is called
    // (a function written on one line is a line with `()` in it)
    let free = |var: &str| !(0..n).any(|k| code(k) && (in_func[k] || rx!(r"\(\)\s*\{").is_match(&lines[k].1)) && sets(&lines[k].1, var));
    let set_within = |var: &str, from: usize, to: usize| (from..to.min(n)).any(|k| code(k) && sets(&lines[k].1, var));
    let set_after = |var: &str, from: usize| (from..n).any(|k| code(k) && sets(&lines[k].1, var));
    // lines after a guard that only run once it passed: up to where its own block, branch or
    // alternative ends
    let follows = |i: usize, from: usize| -> usize {
        let d = depth_of[i];
        let mut k = from;
        while k < n {
            if !text_line[k] {
                let t = lines[k].1.trim();
                if depth_of[k] < d || (depth_of[k] == d && matches!(first_word(t), "else" | "elif")) {
                    break;
                }
                if depth_of[k] == d && (t.ends_with(";;") || t.ends_with(";&")) {
                    k += 1;
                    break;
                }
            }
            k += 1;
        }
        k
    };
    let pin = |out: &mut Vec<Vec<(String, bool)>>, var: &str, literal: bool, from: usize, to: usize| {
        for (k, slot) in out.iter_mut().enumerate().take(to.min(n)).skip(from) {
            if !text_line[k] && sets(&lines[k].1, var) {
                break;
            }
            if !slot.iter().any(|(v, _)| v == var) {
                slot.push((var.to_string(), literal));
            }
        }
    };
    // a guard's body: plain commands only, one of which leaves
    let body_leaves = |from: usize, to: usize, ret: bool, turn: bool| -> bool {
        (from..to).all(|k| text_line[k] || !matches!(first_word(lines[k].1.trim()), "if" | "for" | "while" | "until" | "case"))
            && (from..to).any(|k| code(k) && leaves(&lines[k].1, ret, turn))
    };

    // flags: `for x in "${list[@]}"; do if [[ "$v" == "$x" ]]; then ok=true; ...`
    let arrays = literal_arrays(lines);
    let mut flags: Vec<(String, String)> = Vec::new();
    for (i, (_, l)) in lines.iter().enumerate() {
        if text_line[i] {
            continue;
        }
        let t = l.trim();
        let Some(m) = rx!(r#"^for\s+(\w+)\s+in\s+"\$\{(\w+)\[@\]\}"\s*(?:;\s*do)?\s*$"#).find(t) else { continue };
        let (item, arr) = (m.get(1).unwrap_or(""), m.get(2).unwrap_or(""));
        if !arrays.iter().any(|a| a == arr) {
            continue;
        }
        let Some(end) = close[i] else { continue };
        // inside another loop or a function the flag would carry over from one turn to the next
        if depth_of[i] != 0 {
            continue;
        }
        // the loop variable is the list's item and nothing else
        if (i + 1..end).any(|k| sets(&lines[k].1, item)) {
            continue;
        }
        for j in i + 1..end {
            let c = lines[j].1.trim();
            let Some(cm) = rx!(r#"^if\s+\[\[\s*"\$\{?(\w+)\}?"\s*==?\s*"\$\{?(\w+)\}?"\s*\]\]\s*(?:;\s*then)?\s*$"#).find(c) else { continue };
            let (a, b) = (cm.get(1).unwrap_or(""), cm.get(2).unwrap_or(""));
            let var = if a == item { b } else if b == item { a } else { continue };
            if var == item || set_after(var, i) || !free(var) {
                continue;
            }
            let Some(fi) = close[j] else { continue };
            let upto = alt[j].unwrap_or(fi);
            for (_, body) in lines.iter().take(upto).skip(j + 1) {
                if let Some(fm) = rx!(r#"^(\w+)=["']?(?:true|1|yes)["']?\s*$"#).find(body.trim()) {
                    flags.push((fm.get(1).unwrap_or("").to_string(), var.to_string()));
                }
            }
        }
    }
    // a flag counts only if nothing else can set it: one line turns it on, the others clear it
    flags.retain(|(f, _)| {
        let (mut on, mut off) = (0, 0);
        for (k, (_, l)) in lines.iter().enumerate() {
            if text_line[k] || !sets(l, f) {
                continue;
            }
            let Some(m) = rx!(r#"^(?:local\s+|export\s+)?(\w+)=["']?(\w*)["']?\s*$"#).find(l.trim()) else { return false };
            if m.get(1) != Some(f.as_str()) {
                return false;
            }
            match m.get(2).unwrap_or("") {
                "true" | "1" | "yes" => on += 1,
                "false" | "0" | "no" | "" => off += 1,
                _ => return false,
            }
        }
        on == 1 && off >= 1
    });

    for i in 0..n {
        if text_line[i] {
            continue;
        }
        let t = lines[i].1.trim();
        let first = first_word(t);
        let (ret, turn) = (in_func[i], in_loop[i]);
        if first == "if" {
            let Some(fi) = close[i] else { continue };
            // the condition: up to `; then`, or the whole line when `then` is on the next one
            let cond = t[2..].trim();
            let cond = cond.split_once("; then").map(|(c, _)| c).unwrap_or(cond).trim_end_matches(';').trim();
            let Some((var, positive, literal)) = pinned_by(cond, &flags) else { continue };
            // a value given on the `if` line itself, or anywhere in the part the check covers (a
            // loop there runs its lines again), leaves nothing to rely on
            if !free(&var) || sets(&lines[i].1, &var) {
                continue;
            }
            let upto = alt[i].unwrap_or(fi);
            if positive {
                if !set_within(&var, i + 1, upto) {
                    pin(&mut out, &var, literal, i + 1, upto);
                }
            } else if alt[i].is_none() && body_leaves(i + 1, fi, ret, turn) && !set_after(&var, i) {
                // `if [[ "$v" != "a" && "$v" != "b" ]]; then exit 1; fi`: what follows saw it pass
                pin(&mut out, &var, literal, fi + 1, follows(i, fi + 1));
            }
        } else if first == "case" {
            let Some(esac) = close[i] else { continue };
            let Some(m) = rx!(r#"^case\s+"?\$\{?([A-Za-z_]\w*)\}?"?\s+in\b\s*(.*)$"#).find(t) else { continue };
            let var = m.get(1).unwrap_or("").to_string();
            if !free(&var) || !m.get(2).unwrap_or("").trim().is_empty() {
                continue;
            }
            // branches at this case's own depth: (literal, catch-all, from, to)
            let mut branches: Vec<(bool, bool, usize, usize)> = Vec::new();
            let mut expect = true;
            let mut cur: Option<(bool, bool, usize)> = None;
            let mut odd = false;
            for j in i + 1..esac {
                if text_line[j] {
                    continue;
                }
                let l = lines[j].1.trim();
                if depth_of[j] != depth_of[i] + 1 {
                    continue;
                }
                if expect {
                    match rx!(r"^\(?([^()]*)\)\s*(.*)$").find(l) {
                        Some(lm) => {
                            let labels = lm.get(1).unwrap_or("").trim();
                            let literal = !labels.is_empty()
                                && labels.split('|').all(|x| rx!(concat!("^", r#"(?:"[^"$`\\*?\[]*"|'[^'*?\[]*'|[\w./:@+-]+)"#, "$")).is_match(x.trim()));
                            cur = Some((literal, labels == "*", j));
                            expect = false;
                        }
                        None => odd = true,
                    }
                }
                if l.ends_with(";&") || l.ends_with(";;&") {
                    odd = true; // a branch that runs on into the next
                } else if l.ends_with(";;") {
                    if let Some((literal, all, from)) = cur.take() {
                        branches.push((literal, all, from, j));
                    }
                    expect = true;
                }
            }
            if let Some((literal, all, from)) = cur.take() {
                branches.push((literal, all, from, esac - 1));
            }
            if odd || branches.is_empty() {
                continue;
            }
            for (literal, _, from, to) in &branches {
                if *literal && !set_within(&var, *from, to + 1) {
                    pin(&mut out, &var, true, *from, to + 1);
                }
            }
            // a catch-all that leaves, and every other branch that is not a literal leaves too:
            // past `esac` the value is one of the literals
            let leaves_branch = |b: &(bool, bool, usize, usize)| {
                let label_line = lines[b.2].1.trim();
                let after_label = label_line.split_once(')').map(|(_, r)| r).unwrap_or("");
                leaves(after_label.trim_end_matches(";;"), ret, turn) || body_leaves(b.2 + 1, b.3 + 1, ret, turn)
            };
            if branches.iter().any(|b| b.1) && branches.iter().any(|b| b.0) && branches.iter().filter(|b| !b.0).all(leaves_branch) && !set_after(&var, i) {
                pin(&mut out, &var, true, esac + 1, follows(i, esac + 1));
            }
        } else if t.starts_with("[[") {
            // `[[ "$v" =~ ^[0-9]+$ ]] || exit 1`, `[[ ... ]] || { echo no; exit 1; }`
            let Some(at) = t.find("]] ||") else { continue };
            let (cond, rest) = (&t[..at + 2], t[at + 5..].trim());
            let (ok, end) = if let Some(inner) = rest.strip_prefix('{') {
                if rest.ends_with('}') || rest.ends_with("};") {
                    (leaves(inner.trim_end_matches(';').trim_end_matches('}'), ret, turn), i)
                } else {
                    match close[i] {
                        Some(e) => (inner.trim().is_empty() && body_leaves(i + 1, e, ret, turn), e),
                        None => continue,
                    }
                }
            } else {
                (leaves(rest, ret, turn), i)
            };
            if !ok {
                continue;
            }
            if let Some((var, true, literal)) = pinned_by(cond.trim(), &flags) {
                if free(&var) && !set_after(&var, i + 1) {
                    pin(&mut out, &var, literal, end + 1, follows(i, end + 1));
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(script: &str, needle: &str) -> Vec<String> {
        let lines = crate::shell::logical_lines(script);
        let p: Vec<Vec<String>> = pinned(&lines).into_iter().map(|v| v.into_iter().map(|(n, _)| n).collect()).collect();
        if std::env::var("PINS_DEBUG").is_ok() {
            for (k, (_, l)) in lines.iter().enumerate() {
                eprintln!("{:?} {}", p[k], l);
            }
        }
        let i = lines.iter().position(|(_, l)| l.contains(needle)).expect("needle");
        p[i].clone()
    }

    #[test]
    fn case_branch_with_literals_pins() {
        let s = "case \"$label\" in\n  bug|docs)\n    echo \"l=$label\" >> out\n    ;;\n  *)\n    echo \"other $label\"\n    ;;\nesac\n";
        assert_eq!(at(s, "l=$label"), vec!["label"]);
        assert!(at(s, "other").is_empty());
    }

    #[test]
    fn glob_branch_does_not_pin() {
        let s = "case \"$label\" in\n  bug*)\n    echo \"l=$label\" >> out\n    ;;\nesac\n";
        assert!(at(s, "l=$label").is_empty());
    }

    #[test]
    fn equality_pins_then_part_only() {
        let s = "if [[ \"$x\" == \"yes\" || \"$x\" == \"no\" ]]; then\n  echo \"a=$x\"\nelse\n  echo \"b=$x\"\nfi\necho \"c=$x\"\n";
        assert_eq!(at(s, "a=$x"), vec!["x"]);
        assert!(at(s, "b=$x").is_empty());
        assert!(at(s, "c=$x").is_empty());
    }

    #[test]
    fn rejecting_guard_pins_what_follows() {
        let s = "if [[ \"$x\" != \"a\" && \"$x\" != \"b\" ]]; then\n  exit 1\nfi\necho \"v=$x\"\n";
        assert_eq!(at(s, "v=$x"), vec!["x"]);
        let s = "if [[ \"$x\" != \"a\" && \"$x\" != \"b\" ]]; then\n  echo warn\nfi\necho \"v=$x\"\n";
        assert!(at(s, "v=$x").is_empty());
    }

    #[test]
    fn digits_pattern_pins_and_loose_pattern_does_not() {
        let s = "[[ \"$n\" =~ ^[0-9]+$ ]] || exit 1\necho \"n=$n\"\n";
        assert_eq!(at(s, "n=$n"), vec!["n"]);
        let s = "[[ \"$n\" =~ ^[0-9]+ ]] || exit 1\necho \"n=$n\"\n";
        assert!(at(s, "n=$n").is_empty());
        let s = "[[ \"$n\" =~ ^.+$ ]] || exit 1\necho \"n=$n\"\n";
        assert!(at(s, "n=$n").is_empty());
        let s = "[[ \"$n\" =~ ^[a-z_.-]+$ ]] || exit 1\necho \"n=$n\"\n";
        assert!(at(s, "n=$n").is_empty());
    }

    #[test]
    fn flag_from_a_loop_over_literals() {
        let s = "valid=(\n  \"Team/A b\"\n  \"Team/C\"\n)\nok=false\nfor v in \"${valid[@]}\"; do\n  if [[ \"$label\" == \"$v\" ]]; then\n    ok=true\n    break\n  fi\ndone\nif [[ \"$ok\" == \"true\" ]]; then\n  echo \"label=$label\" >> out\nelse\n  echo \"bad $label\"\nfi\n";
        assert!(at(s, "label=$label").contains(&"label".to_string()));
        assert!(at(s, "bad").is_empty());
    }

    #[test]
    fn flag_set_elsewhere_does_not_count() {
        let s = "valid=(\"a\" \"b\")\nok=true\nfor v in \"${valid[@]}\"; do\n  if [[ \"$label\" == \"$v\" ]]; then\n    ok=true\n  fi\ndone\nif [[ \"$ok\" == \"true\" ]]; then\n  echo \"label=$label\" >> out\nfi\n";
        assert!(!at(s, "label=$label").contains(&"label".to_string()));
    }

    #[test]
    fn array_with_a_variable_is_not_a_fixed_list() {
        let s = "valid=(\"a\" \"$EXTRA\")\nok=false\nfor v in \"${valid[@]}\"; do\n  if [[ \"$label\" == \"$v\" ]]; then\n    ok=true\n  fi\ndone\nif [[ \"$ok\" == \"true\" ]]; then\n  echo \"label=$label\" >> out\nfi\n";
        assert!(!at(s, "label=$label").contains(&"label".to_string()));
    }

    #[test]
    fn reassignment_ends_the_pin() {
        let s = "if [[ \"$x\" == \"yes\" ]]; then\n  x=$(cat other)\n  echo \"a=$x\"\nfi\n";
        assert!(at(s, "a=$x").is_empty());
    }

    #[test]
    fn long_prompt_and_program_before_the_check() {
        let s = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/safe_answer_checked_against_list/.github/workflows/label.yml")).unwrap();
        let run = s.split("run: |\n").nth(1).unwrap();
        let script: String = run.lines().take_while(|l| l.starts_with("          ") || l.trim().is_empty()).map(|l| l.trim_start_matches("          ")).collect::<Vec<_>>().join("\n");
        assert!(at(&script, "\"label=$label\"").contains(&"label".to_string()));
    }

    #[test]
    fn a_deny_list_is_not_a_check() {
        let s = "case \"$label\" in\n  *\" \"*) echo no; exit 1 ;;\nesac\necho \"l=$label\"\n";
        assert!(at(s, "l=$label").is_empty());
    }

    #[test]
    fn allow_list_case_that_exits_pins_what_follows() {
        let s = "case \"$label\" in\n  bug|docs)\n    ;;\n  *)\n    echo bad\n    exit 1\n    ;;\nesac\ngh pr edit --add-label \"$label\"\n";
        assert_eq!(at(s, "gh pr edit"), vec!["label"]);
    }

    #[test]
    fn a_guard_does_not_reach_the_other_branch() {
        let s = "if [[ -n \"$STRICT\" ]]; then\n  if [[ \"$x\" != \"a\" && \"$x\" != \"b\" ]]; then\n    exit 1\n  fi\n  echo \"in=$x\"\nelse\n  echo \"out=$x\"\nfi\necho \"after=$x\"\n";
        assert_eq!(at(s, "in=$x"), vec!["x"]);
        assert!(at(s, "out=$x").is_empty());
        assert!(at(s, "after=$x").is_empty());
    }

    #[test]
    fn an_exit_that_may_not_run_or_is_only_text_does_not_count() {
        let s = "if [[ \"$x\" != \"a\" ]]; then\n  [[ -n \"$STRICT\" ]] && exit 1\nfi\necho \"v=$x\"\n";
        assert!(at(s, "v=$x").is_empty());
        let s = "if [[ \"$x\" != \"a\" ]]; then\n  echo \"bad; exit code would be 1\"\nfi\necho \"v=$x\"\n";
        assert!(at(s, "v=$x").is_empty());
    }

    #[test]
    fn every_way_of_setting_the_variable_ends_the_pin() {
        for line in ["x+=\"more\"", "read -r x rest <<< \"$R\"", "for x in $R; do :; done", "printf -v x '%s' \"$R\"", "[[ -n \"$Y\" ]] && x=$R", ": \"${x:=$R}\"", "declare -g x=$R", "mapfile -t x < f"] {
            let s = format!("if [[ \"$x\" != \"a\" ]]; then\n  exit 1\nfi\n{line}\necho \"v=$x\"\n");
            assert!(at(&s, "v=$x").is_empty(), "{line}");
        }
    }

    #[test]
    fn unquoted_in_single_brackets_does_not_count() {
        let s = "if [ $x = bug ]; then\n  echo \"a=$x\"\nfi\n";
        assert!(at(s, "a=$x").is_empty());
    }

    #[test]
    fn loop_test_with_a_second_condition_sets_no_flag() {
        let s = "valid=(\"a\" \"b\")\nok=false\nfor v in \"${valid[@]}\"; do\n  if [[ \"$label\" == \"$v\" ]] || [[ \"$label\" == *\"$v\"* ]]; then\n    ok=true\n  fi\ndone\nif [[ \"$ok\" == \"true\" ]]; then\n  echo \"label=$label\" >> out\nfi\n";
        assert!(!at(s, "label=$label").contains(&"label".to_string()));
    }
}
