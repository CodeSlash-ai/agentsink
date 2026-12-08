//! Where a shell variable is known to hold one of a fixed set of values.
//!
//! A model's answer, or an outsider's text, that the script compares for equality with literals
//! it wrote itself (`case "$label" in bug|docs)`, `[[ "$x" == "yes" ]]`, a loop over an array of
//! literals that sets a flag) is no longer the attacker's choice of text inside the part of the
//! script that only runs when the comparison held. The same goes for a value matched against an
//! anchored pattern of letters, digits, `.`, `_` and `-`.
//!
//! Everything here errs towards "not checked": a form that is not recognised changes nothing.

use crate::rx;

/// A pattern that only letters, digits, `.`, `_` and `-` can match, anchored at both ends.
fn harmless_pattern(p: &str) -> bool {
    let Some(inner) = p.strip_prefix('^').and_then(|s| s.strip_suffix('$')) else { return false };
    if inner.is_empty() || inner.contains("A-z") {
        return false;
    }
    rx!(r"^(?:(?:\[[0-9A-Za-z_.\-]+\]|[0-9A-Za-z_-]|\\\.)(?:[+*?]|\{\d+(?:,\d*)?\})?)+$").is_match(inner)
}

fn var_of(piece: &str) -> Option<&str> {
    rx!(r#"^"?\$\{?([A-Za-z_]\w*)\}?"?$"#).find(piece.trim()).and_then(|m| m.get(1))
}

/// The variable a condition pins when it holds (`positive`) or when it fails (`!positive`), for
/// conditions made only of comparisons of one variable with literals or with a harmless pattern.
fn pinned_by(cond: &str, flags: &[(String, String)]) -> Option<(String, bool)> {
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
            return Some((var.clone(), holds != negated));
        }
    }
    // one bracket pair, or one per comparison: both read the same once the brackets are gone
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
    for piece in inner.split(joiner) {
        let piece = piece.trim();
        let (lhs, ok) = if let Some(m) = rx!(concat!(r#"^(\S+)\s*(==|=|!=)\s*("#, r#"(?:"[^"$`\\]*"|'[^']*'|[\w./:@+-]+)"#, r")$")).find(piece) {
            let eq = m.get(2) != Some("!=");
            (m.get(1).unwrap_or(""), eq == positive)
        } else if let Some(m) = rx!(r"^(\S+)\s*=~\s*(\S+)$").find(piece) {
            (m.get(1).unwrap_or(""), positive && harmless_pattern(m.get(2).unwrap_or("")))
        } else {
            return None;
        };
        if !ok {
            return None;
        }
        let v = var_of(lhs)?;
        match &var {
            Some(prev) if prev != v => return None,
            _ => var = Some(v.to_string()),
        }
    }
    var.map(|v| (v, positive != negated))
}

fn first_word(t: &str) -> &str {
    t.split(|c: char| c.is_whitespace() || c == ';').next().unwrap_or("")
}

fn leaves(t: &str) -> bool {
    let t = t.trim();
    rx!(r"(?:^|[;{&|]\s*|\bthen\s+)(?:exit|return|continue|break)\b").is_match(t)
}

fn assigns(t: &str, var: &str) -> bool {
    let t = t.trim_start();
    let t = ["export ", "local ", "readonly ", "declare "].iter().find_map(|p| t.strip_prefix(p)).unwrap_or(t);
    (t.starts_with(var) && t[var.len()..].starts_with('=') && !t[var.len()..].starts_with("=="))
        || (t.contains("read") && rx!(r"(?:^|[|;&]\s*)read\b[^|;&]*\s(\w+)\s*(?:$|[;<|&])").find(t).and_then(|m| m.get(1)) == Some(var))
}

/// Arrays whose every element is a literal the script wrote: `names=("a" "b")`, over one line
/// or several.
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
    // an array that is changed anywhere else is not a fixed list
    out.retain(|name| {
        !lines.iter().any(|(_, l)| {
            l.contains(&format!("{name}+=")) || l.match_indices(&format!("{name}[")).any(|(at, m)| l[at + m.len()..].split_once(']').map(|(_, rest)| rest.starts_with('=')).unwrap_or(false))
        })
    });
    out
}

/// For each line, the variables that hold a value from a fixed set there.
pub fn pinned(lines: &[(usize, String)]) -> Vec<Vec<String>> {
    let n = lines.len();
    let mut out: Vec<Vec<String>> = vec![Vec::new(); n];
    // cheap way out: nothing below can apply to a script without a comparison
    if !lines.iter().any(|(_, l)| l.contains("case ") || l.contains("==") || l.contains("=~") || l.contains(" = ") || l.contains("!=")) {
        return out;
    }
    // block structure: for every line that opens a block, the line that closes it, and for an
    // `if`, where its first `else` or `elif` is
    let mut close: Vec<Option<usize>> = vec![None; n];
    let mut alt: Vec<Option<usize>> = vec![None; n];
    let mut depth_of: Vec<usize> = vec![0; n];
    let mut stack: Vec<usize> = Vec::new();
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
            if let Some(m) = rx!(r#"<<-?\s*['"]?([A-Za-z_]\w*)['"]?"#).find(l) {
                heredoc = m.get(1).map(|d| d.to_string());
            }
        }
        let first = first_word(t);
        let closes = matches!(first, "fi" | "esac" | "done") || t.starts_with('}');
        if closes {
            match stack.pop() {
                Some(o) => close[o] = Some(i),
                None => return out, // the blocks do not add up: not understood, so nothing is pinned
            }
        }
        if matches!(first, "else" | "elif") {
            if let Some(&o) = stack.last() {
                if alt[o].is_none() {
                    alt[o] = Some(i);
                }
            }
        }
        depth_of[i] = stack.len();
        let opens = matches!(first, "if" | "for" | "while" | "until" | "case");
        let brace = t.ends_with('{');
        if (opens && !rx!(r"(?:^|[;\s])(?:fi|esac|done)\s*(?:$|[;#|&)])").is_match(t)) || (brace && !opens) {
            stack.push(i);
        }
    }
    if !stack.is_empty() || heredoc.is_some() || in_string {
        return out;
    }
    // where the scope a line sits in ends: the block that holds it, or the script
    let scope_end = |i: usize| -> usize {
        let mut best = n;
        for (o, c) in close.iter().enumerate() {
            if let Some(c) = c {
                if o < i && *c > i && *c < best {
                    best = *c;
                }
            }
        }
        best
    };
    let pin = |out: &mut Vec<Vec<String>>, var: &str, from: usize, to: usize| {
        for (k, slot) in out.iter_mut().enumerate().take(to.min(n)).skip(from) {
            if assigns(&lines[k].1, var) {
                break;
            }
            if !slot.iter().any(|v| v == var) {
                slot.push(var.to_string());
            }
        }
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
        for j in i + 1..end {
            let c = lines[j].1.trim();
            let Some(cm) = rx!(r#"^if\s+\[\[?\s*"\$\{?(\w+)\}?"\s*==?\s*"\$\{?(\w+)\}?"\s*\]\]?\s*(?:;\s*then)?\s*(.*)$"#).find(c) else { continue };
            let (a, b) = (cm.get(1).unwrap_or(""), cm.get(2).unwrap_or(""));
            let var = if a == item { b } else if b == item { a } else { continue };
            if var == item {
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
    // a flag counts only if nothing else can set it: every other assignment clears it
    flags.retain(|(f, _)| {
        let sets = lines.iter().filter(|(_, l)| rx!(r"^\s*(?:local\s+|export\s+)?(\w+)=").find(l).and_then(|m| m.get(1)) == Some(f.as_str()));
        let (mut on, mut off) = (0, 0);
        for (_, l) in sets {
            let v = l.trim().split_once('=').map(|(_, v)| v.trim().trim_matches(|c| c == '"' || c == '\'')).unwrap_or("");
            match v {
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
        if first == "if" {
            let Some(fi) = close[i] else { continue };
            // the condition: up to `; then`, or the whole line when `then` is on the next one
            let cond = t[2..].trim();
            let cond = cond.split_once("; then").map(|(c, _)| c).unwrap_or(cond).trim_end_matches(';').trim();
            // `if printf '%s\n' "${list[@]}" | grep -Fxq -- "$v"`: a whole-line, fixed-string match
            let listed = rx!(r#""\$\{(\w+)\[@\]\}"[^|]*\|\s*grep\s+(-\w+)\s+(?:--\s+)?"\$\{?(\w+)\}?"\s*$"#).find(cond).and_then(|m| {
                let (arr, fl, v) = (m.get(1)?, m.get(2)?, m.get(3)?);
                (arrays.iter().any(|a| a == arr) && fl.contains('F') && fl.contains('x') && !fl.contains('v')).then(|| (v.to_string(), true))
            });
            let Some((var, positive)) = listed.or_else(|| pinned_by(cond, &flags)) else { continue };
            let upto = alt[i].unwrap_or(fi);
            if positive {
                pin(&mut out, &var, i + 1, upto);
            } else if alt[i].is_none() && lines.iter().take(fi).skip(i).any(|(_, l)| leaves(l)) && depth_ok(&lines[i + 1..fi]) {
                // `if [[ "$v" != "a" && "$v" != "b" ]]; then exit 1; fi`: what follows saw it pass
                pin(&mut out, &var, fi + 1, scope_end(i));
            }
        } else if first == "case" {
            let Some(esac) = close[i] else { continue };
            let Some(m) = rx!(r#"^case\s+"?\$\{?([A-Za-z_]\w*)\}?"?\s+in\b\s*(.*)$"#).find(t) else { continue };
            let var = m.get(1).unwrap_or("").to_string();
            // branches at this case's own depth
            let mut branches: Vec<(bool, usize, usize, bool)> = Vec::new(); // (literal, from, to, leaves)
            let mut j = i + 1;
            let mut expect = true;
            let mut cur: Option<(bool, usize)> = None;
            let mut exits = false;
            while j < esac {
                let l = lines[j].1.trim();
                let own = depth_of[j] == depth_of[i] + 1;
                if own && expect {
                    if let Some(lm) = rx!(r"^\(?([^()]*)\)\s*(.*)$").find(l) {
                        let labels = lm.get(1).unwrap_or("");
                        let literal = !labels.trim().is_empty()
                            && labels.split('|').all(|x| rx!(concat!("^", r#"(?:"[^"$`\\*?\[]*"|'[^'*?\[]*'|[\w./:@+-]+)"#, "$")).is_match(x.trim()));
                        cur = Some((literal, j));
                        expect = false;
                        exits = leaves(lm.get(2).unwrap_or(""));
                    }
                } else if own && !l.starts_with(";;") {
                    exits = exits || leaves(l);
                }
                if own && (l.ends_with(";;") || l.ends_with(";&")) {
                    if let Some((literal, from)) = cur.take() {
                        branches.push((literal, from, j, exits));
                    }
                    expect = true;
                    exits = false;
                }
                j += 1;
            }
            if let Some((literal, from)) = cur.take() {
                branches.push((literal, from, esac - 1, exits));
            }
            if branches.is_empty() {
                continue;
            }
            for (literal, from, to, _) in &branches {
                if *literal {
                    pin(&mut out, &var, *from, to + 1);
                }
            }
            // every branch that is not a literal leaves: past `esac` the value is one of the literals
            if branches.iter().any(|b| !b.0) && branches.iter().filter(|b| !b.0).all(|b| b.3) {
                pin(&mut out, &var, esac + 1, scope_end(i));
            }
        } else if t.starts_with("[[") || t.starts_with("[ ") {
            // `[[ "$v" =~ ^[0-9]+$ ]] || exit 1`, `[[ ... ]] || { echo no; exit 1; }`
            let Some((cond, rest)) = t.split_once("||").filter(|(c, _)| !c.contains("&&")) else { continue };
            let rest = rest.trim();
            let tail_ok = if rest.starts_with('{') {
                let end = if rest.ends_with('}') || rest.ends_with("};") { Some(i) } else { close[i] };
                end.map(|e| (lines.iter().take(e + 1).skip(i).any(|(_, l)| leaves(l)), e))
            } else {
                Some((rx!(r"^(?:exit|return)\b").is_match(rest), i))
            };
            let Some((true, end)) = tail_ok else { continue };
            // the `||` may sit inside the brackets: only a condition that parses on its own counts
            if let Some((var, true)) = pinned_by(cond.trim(), &flags) {
                pin(&mut out, &var, end + 1, scope_end(i));
            }
        }
    }
    out
}

/// The body of a guard holds no nested block that could skip its `exit`.
fn depth_ok(body: &[(usize, String)]) -> bool {
    !body.iter().any(|(_, l)| matches!(first_word(l.trim()), "if" | "for" | "while" | "until" | "case"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(script: &str, needle: &str) -> Vec<String> {
        let lines: Vec<(usize, String)> = script.split('\n').enumerate().map(|(i, l)| (i, l.to_string())).collect();
        let p = pinned(&lines);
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
}
