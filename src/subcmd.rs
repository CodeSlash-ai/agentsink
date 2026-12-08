//! A Python or JavaScript program that is several programs in one file.
//!
//! `tool.py triage` and `tool.py publish` share a file and little else. A job that calls one of
//! them runs none of what the other does, so the other's branch, and the functions only that
//! branch reaches, are blanked out line for line before the file is read.
//!
//! Only the plainest forms are understood: an `if`/`elif` chain or a `switch` that compares the
//! command word with literals. Anything that could reach code by name (decorators that register
//! commands, `getattr`, a table of handlers) leaves the file whole.

use crate::rx;

fn indent_of(l: &str) -> usize {
    l.len() - l.trim_start().len()
}

/// The text without quoted single words: a command's name in `add_parser('triage')` or
/// `case 'triage':` is not a call to the function of that name.
fn unquoted(text: &str) -> String {
    rx!(r#"'[\w-]+'|"[\w-]+""#).replace_all(text, |_| "''".to_string())
}

fn word_in(text: &str, word: &str) -> bool {
    let b = text.as_bytes();
    let mut from = 0;
    while let Some(at) = text[from..].find(word) {
        let (s, e) = (from + at, from + at + word.len());
        let left = s == 0 || !(b[s - 1].is_ascii_alphanumeric() || b[s - 1] == b'_');
        let right = e >= b.len() || !(b[e].is_ascii_alphanumeric() || b[e] == b'_');
        if left && right {
            return true;
        }
        from = e;
    }
    false
}

/// The program with only what subcommand `sub` runs left in it, or None when the file does not
/// pick its work that way, `sub` is not one of its commands, or it is not understood.
pub fn only(text: &str, ext: &str, sub: &str) -> Option<String> {
    if text.len() > 400_000 || !rx!(r"^[A-Za-z][\w-]*$").is_match(sub) || !text.contains(sub) {
        return None;
    }
    let out = if ext == "py" { python(text, sub) } else { javascript(text, sub) }?;
    (out != text).then_some(out)
}

fn python(text: &str, sub: &str) -> Option<String> {
    // code reached by name: not something a reading of branches can follow
    if ["getattr(", "globals()", "locals()", "set_defaults(func", ".command(", "fire.Fire", "importlib", "eval(", "exec(", "vars(", "__dict__", "sys.modules", "__file__", "sys.argv[0]"]
        .iter()
        .any(|w| text.contains(w))
    {
        return None;
    }
    let lines: Vec<&str> = text.split('\n').collect();
    let n = lines.len();
    let head = rx!(concat!(
        r#"^(\s*)(if|elif)\s+\(?\s*("#,
        r"(?:args|opts|options|ns|parsed|argv)\.\w+|sys\.argv\[1\]|process\.argv\[2\]|argv\[[012]\]|args\[0\]|argv\._\[0\]|cmd|command|subcommand|mode|action|task|op",
        r#")\s*==\s*['"]([\w-]+)['"]\s*\)?\s*:\s*(.*)$"#
    ));
    // (line, indent, keyword, subject, name, inline body)
    let mut tests: Vec<(usize, usize, bool, String, String, bool)> = Vec::new();
    for (i, l) in lines.iter().enumerate() {
        if let Some(m) = head.find(l) {
            let body = m.get(5).unwrap_or("").trim();
            tests.push((
                i,
                m.get(1).unwrap_or("").len(),
                m.get(2) == Some("elif"),
                m.get(3).unwrap_or("").to_string(),
                m.get(4).unwrap_or("").to_string(),
                !body.is_empty() && !body.starts_with('#'),
            ));
        }
    }
    // one subject decides: the one compared with `sub`
    let subject = tests.iter().find(|t| t.4 == sub).map(|t| t.3.clone())?;
    let tests: Vec<_> = tests.into_iter().filter(|t| t.3 == subject).collect();
    if tests.len() < 2 {
        return None;
    }
    // the subject must be the command word itself: `sys.argv[1]`, a name given that value once,
    // or the attribute argparse stores the subcommand in. A mode read from an option, the
    // environment or a function's parameter is something else.
    let is_command_word = if subject == "sys.argv[1]" {
        true
    } else if let Some((_, attr)) = subject.rsplit_once('.') {
        text.contains("add_subparsers(") && (text.contains(&format!("dest='{attr}'")) || text.contains(&format!("dest=\"{attr}\"")))
    } else {
        let gives: Vec<&&str> = lines.iter().filter(|l| l.trim_start().starts_with(&format!("{subject} =")) || l.trim_start().starts_with(&format!("{subject}="))).collect();
        // the word itself and nothing that could stand in for it (`os.environ.get(...) or sys.argv[1]`)
        gives.len() == 1
            && gives[0].trim_start().strip_prefix(subject.as_str()).map(|r| r.trim_start()).and_then(|r| r.strip_prefix('=')).map(|rhs| {
                rx!(r#"^\s*sys\.argv\[1\](?:\.(?:lower|strip)\(\))*(?:\s+if\s+len\(sys\.argv\)\s*>\s*1\s+else\s+['"][\w-]*['"])?\s*(?:#.*)?$"#).is_match(rhs)
            }).unwrap_or(false)
    };
    // and it must not be walked over several words or given another value on the way
    let rebound = text.contains(&format!("for {subject} in")) || lines.iter().any(|l| {
        l.match_indices(subject.as_str()).any(|(at, m)| {
            let rest = l[at + m.len()..].trim_start();
            subject.contains('.') && rest.starts_with('=') && !rest.starts_with("==")
        })
    }) || text.contains(".pop(0)") || text.contains("argv[1:]") || text.contains("argv[2:]");
    if !is_command_word || rebound {
        return None;
    }
    let body_end = |i: usize, ind: usize| -> usize {
        let mut j = i + 1;
        let mut last = i;
        while j < n {
            let l = lines[j];
            if !l.trim().is_empty() {
                if indent_of(l) <= ind {
                    break;
                }
                last = j;
            }
            j += 1;
        }
        last
    };
    let mut keep = vec![true; n];
    let mut inline_cut: Vec<usize> = Vec::new();
    // which tests share an `if`/`elif` chain with the one for `sub`
    let mut chain_of: Vec<usize> = Vec::new();
    for (k, t) in tests.iter().enumerate() {
        let joins = k > 0 && t.2 && tests[k - 1].1 == t.1;
        chain_of.push(if joins { chain_of[k - 1] } else { k });
    }
    let sub_chains: Vec<usize> = tests.iter().enumerate().filter(|(_, t)| t.4 == sub).map(|(k, _)| chain_of[k]).collect();
    for (k, (i, ind, _, _, name, inline)) in tests.iter().enumerate() {
        let end = body_end(*i, *ind);
        let in_sub_chain = sub_chains.contains(&chain_of[k]);
        if name != sub {
            keep[*i + 1..=end].iter_mut().for_each(|k| *k = false);
            if *inline {
                inline_cut.push(*i);
            }
        }
        // the `else:` that closes a chain runs only when no command matched
        let mut j = end + 1;
        while j < n && lines[j].trim().is_empty() {
            j += 1;
        }
        if in_sub_chain && j < n && indent_of(lines[j]) == *ind && lines[j].trim_start().starts_with("else") && lines[j].trim_end().ends_with(':') {
            let e = body_end(j, *ind);
            keep[j + 1..=e].iter_mut().for_each(|k| *k = false);
        }
    }
    // top-level definitions, each with the decorators above it
    let mut defs: Vec<(String, usize, usize, bool)> = Vec::new(); // name, from, to, decorated
    let mut i = 0;
    while i < n {
        let l = lines[i];
        if let Some(m) = rx!(r"^(?:async\s+def|def|class)\s+([A-Za-z_]\w*)").find(l) {
            let mut from = i;
            let mut decorated = false;
            while from > 0 && lines[from - 1].starts_with('@') {
                from -= 1;
                decorated = true;
            }
            let mut j = i + 1;
            let mut last = i;
            while j < n {
                let x = lines[j];
                if !x.trim().is_empty() {
                    let closes_signature = x.starts_with(')') || x.starts_with(']') || x.starts_with('}');
                    if indent_of(x) == 0 && !closes_signature && !x.starts_with('#') {
                        break;
                    }
                    last = j;
                }
                j += 1;
            }
            defs.push((m.get(1).unwrap_or("").to_string(), from, last, decorated));
            i = last + 1;
        } else {
            i += 1;
        }
    }
    let in_def = |k: usize| defs.iter().any(|(_, a, b, _)| k >= *a && k <= *b);
    let piece = |a: usize, b: usize| -> String {
        (a..=b).filter(|k| keep[*k] && !inline_cut.contains(k)).map(|k| lines[k]).collect::<Vec<_>>().join("\n")
    };
    let mut reached = unquoted(&(0..n).filter(|k| keep[*k] && !in_def(*k) && !inline_cut.contains(k)).map(|k| lines[k]).collect::<Vec<_>>().join("\n"));
    let mut live = vec![false; defs.len()];
    loop {
        let mut grew = false;
        for (d, (name, a, b, decorated)) in defs.iter().enumerate() {
            if !live[d] && (*decorated || name.starts_with("__") || word_in(&reached, name)) {
                live[d] = true;
                reached.push('\n');
                reached.push_str(&unquoted(&piece(*a, *b)));
                grew = true;
            }
        }
        if !grew {
            break;
        }
    }
    for (d, (_, a, b, _)) in defs.iter().enumerate() {
        if !live[d] {
            keep[*a..=*b].iter_mut().for_each(|k| *k = false);
        }
    }
    // what is left must not start the program over with another command: a call back into the
    // function that holds the chain, or another command's name as a word of its own
    let holder = defs.iter().find(|(_, a, b, _)| tests[0].0 >= *a && tests[0].0 <= *b).map(|(name, _, _, _)| name.clone());
    let test_lines: Vec<usize> = tests.iter().map(|t| t.0).collect();
    for k in 0..n {
        if !keep[k] || inline_cut.contains(&k) {
            continue;
        }
        let l = lines[k];
        if let Some(h) = &holder {
            if in_def(k) && !l.trim_start().starts_with("def ") && !l.trim_start().starts_with("async def ") && word_in(l, h) {
                return None;
            }
        }
        if !test_lines.contains(&k) && !l.contains("add_parser") && !l.contains("choices") {
            for t in &tests {
                if t.4 != sub && (l.contains(&format!("'{}'", t.4)) || l.contains(&format!("\"{}\"", t.4))) {
                    return None;
                }
            }
        }
    }
    Some(
        lines
            .iter()
            .enumerate()
            .map(|(k, l)| {
                if !keep[k] {
                    ""
                } else if inline_cut.contains(&k) {
                    // `if cmd == "x": run_x()` on one line: the test stays, what it runs goes
                    l.rsplit_once(':').map(|(h, _)| h).unwrap_or(l)
                } else {
                    l
                }
            })
            .collect::<Vec<_>>()
            .join("\n"),
    )
}

/// Position just past the brace that closes the one at `open`, skipping strings and comments.
fn close_of(b: &[u8], open: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut i = open;
    while i < b.len() {
        match b[i] {
            b'\'' | b'"' | b'`' => {
                let q = b[i];
                i += 1;
                while i < b.len() && b[i] != q {
                    if b[i] == b'\\' {
                        i += 1;
                    }
                    if q != b'`' && b[i.min(b.len() - 1)] == b'\n' {
                        return None;
                    }
                    i += 1;
                }
            }
            b'/' if b.get(i + 1) == Some(&b'/') => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                i += 2;
                while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                    i += 1;
                }
                i += 1;
            }
            b'{' => depth += 1,
            b'}' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(i + 1);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn blank(out: &mut [u8], from: usize, to: usize) {
    for c in out.iter_mut().take(to).skip(from) {
        if *c != b'\n' {
            *c = b' ';
        }
    }
}

fn javascript(text: &str, sub: &str) -> Option<String> {
    if !text.is_ascii() {
        return None; // positions below are bytes; a file with other text is left whole
    }
    if [".command(", "yargs", "eval(", "new Function", "require(process", "import(process", "__filename", "process.argv[1]", "import.meta", "argv.slice", "argv.shift"].iter().any(|w| text.contains(w)) {
        return None;
    }
    // the one name that holds the command word: declared once, from `process.argv[2]`
    let holds_word = |subject: &str| -> bool {
        if subject == "process.argv[2]" {
            return true;
        }
        if !subject.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'$') {
            return false;
        }
        let declared: usize = ["const", "let", "var"].iter().map(|kw| text.matches(&format!("{kw} {subject} ")).count() + text.matches(&format!("{kw} {subject}=")).count()).sum();
        let from_argv = ["const", "let", "var"].iter().any(|kw| text.contains(&format!("{kw} {subject} = process.argv[2]")));
        let reassigned = text.match_indices(&format!("{subject} =")).filter(|(at, m)| {
            let before_ok = *at == 0 || !(text.as_bytes()[at - 1].is_ascii_alphanumeric() || matches!(text.as_bytes()[at - 1], b'_' | b'.' | b'$'));
            before_ok && !text[at + m.len()..].starts_with('=')
        }).count();
        // a function's parameter of the same name is another variable
        let shadowed = text.contains(&format!("{subject} =>"))
            || text.contains(&format!("({subject}) =>"))
            || text.match_indices("function").any(|(at, _)| {
                let rest = &text[at..];
                match (rest.find('('), rest.find(')')) {
                    (Some(o), Some(c)) if o < c && c - o < 200 => rest[o + 1..c].split(',').any(|p| p.trim().split('=').next().unwrap_or("").trim() == subject),
                    _ => false,
                }
            });
        let alone = ["const", "let", "var"].iter().any(|kw| rx!(r"=\s*process\.argv\[2\]\s*;?\s*(?://[^\n]*)?(?:\n|$)").is_match(text) && text.contains(&format!("{kw} {subject} = process.argv[2]")));
        declared == 1 && from_argv && alone && reassigned == 1 && !shadowed
    };
    let mut subjects: Vec<String> = Vec::new();
    let mut others: Vec<String> = Vec::new();
    let b = text.as_bytes();
    let mut out: Vec<u8> = b.to_vec();
    let mut cut = false;
    // switch (cmd) { case 'a': ... break; case 'b': ... }
    let sw = rx!(concat!(
        r"\bswitch\s*\(\s*(",
        r"(?:args|opts|options|ns|parsed|argv)\.\w+|sys\.argv\[1\]|process\.argv\[2\]|argv\[[012]\]|args\[0\]|argv\._\[0\]|cmd|command|subcommand|mode|action|task|op",
        r")\s*\)\s*\{"
    ));
    for m in sw.find_all(text) {
        if !holds_word(m.get(1).unwrap_or("")) {
            return None;
        }
        subjects.push(m.get(1).unwrap_or("").to_string());
        let open = m.end - 1;
        let end = close_of(b, open)?;
        // labels at the switch's own depth
        let mut labels: Vec<(usize, usize, Option<String>)> = Vec::new(); // label start, code start, name (None: default)
        let mut depth = 0usize;
        let mut i = open;
        while i < end {
            match b[i] {
                b'\'' | b'"' | b'`' => {
                    let q = b[i];
                    i += 1;
                    while i < end && b[i] != q {
                        if b[i] == b'\\' {
                            i += 1;
                        }
                        i += 1;
                    }
                }
                b'{' => depth += 1,
                b'}' => depth = depth.saturating_sub(1),
                b'c' | b'd' if depth == 1 => {
                    let rest = &text[i..end];
                    if let Some(lm) = rx!(r#"^(?:case\s+['"]([\w-]+)['"]|default)\s*:"#).find(rest) {
                        let prev_ok = i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_' || b[i - 1] == b'.');
                        if prev_ok {
                            labels.push((i, i + lm.end, lm.get(1).map(|s| s.to_string())));
                            i += lm.end;
                            continue;
                        }
                    }
                }
                _ => {}
            }
            i += 1;
        }
        if labels.len() < 2 || !labels.iter().any(|(_, _, n)| n.as_deref() == Some(sub)) {
            continue;
        }
        // segments: labels with no code between them share what follows
        let mut segs: Vec<(Vec<Option<String>>, usize, usize)> = Vec::new();
        let mut names: Vec<Option<String>> = Vec::new();
        for (k, (_, code, name)) in labels.iter().enumerate() {
            names.push(name.clone());
            let stop = labels.get(k + 1).map(|l| l.0).unwrap_or(end - 1);
            if !text[*code..stop].trim().is_empty() {
                segs.push((std::mem::take(&mut names), *code, stop));
            }
        }
        // a branch that runs on into the next one is not a branch of its own
        // its last statement must leave; one that only may (`if (x) break;`) does not count
        let last = segs.len().saturating_sub(1);
        let runs_on = |a: usize, z: usize| -> bool {
            let code = rx!(r"(?s)/\*.*?\*/|//[^\n]*").replace_all(&text[a..z], |_| String::new());
            let end = code.trim().trim_end_matches('}').trim();
            !end.lines().last().map(|l| rx!(r"^\s*(?:break|return\b[^\n]*|throw\b[^\n]*|process\.exit\([^\n]*)\s*;?\s*$").is_match(l)).unwrap_or(false)
        };
        if segs.iter().take(last).any(|(_, a, z)| runs_on(*a, *z)) {
            return None;
        }
        others.extend(labels.iter().filter_map(|(_, _, n)| n.clone()).filter(|n| n != sub));
        for (names, a, z) in &segs {
            if !names.iter().any(|n| n.as_deref() == Some(sub)) {
                blank(&mut out, *a, *z);
                cut = true;
            }
        }
    }
    // if (cmd === 'a') { ... } else if (cmd === 'b') { ... } else { ... }
    let test = rx!(concat!(
        r"\bif\s*\(\s*(",
        r"(?:args|opts|options|ns|parsed|argv)\.\w+|sys\.argv\[1\]|process\.argv\[2\]|argv\[[012]\]|args\[0\]|argv\._\[0\]|cmd|command|subcommand|mode|action|task|op",
        r#")\s*===?\s*['"]([\w-]+)['"]\s*\)\s*\{"#
    ));
    let tests = test.find_all(text);
    if tests.len() >= 2 && tests.iter().any(|m| m.get(2) == Some(sub)) {
        // the `else` of the chain the test for `sub` is in runs only when no command matched
        let chained = |k: usize| k > 0 && rx!(r"^\s*else\s*$").is_match(&text[close_of(b, tests[k - 1].end - 1).unwrap_or(0)..tests[k].start]);
        let mut chain_of: Vec<usize> = Vec::new();
        for k in 0..tests.len() {
            chain_of.push(if chained(k) { chain_of[k - 1] } else { k });
        }
        let sub_chains: Vec<usize> = (0..tests.len()).filter(|k| tests[*k].get(2) == Some(sub)).map(|k| chain_of[k]).collect();
        for (k, m) in tests.iter().enumerate() {
            if !holds_word(m.get(1).unwrap_or("")) {
                return None;
            }
            subjects.push(m.get(1).unwrap_or("").to_string());
            if m.get(2) != Some(sub) {
                others.push(m.get(2).unwrap_or("").to_string());
            }
            let open = m.end - 1;
            let end = close_of(b, open)?;
            if m.get(2) != Some(sub) {
                blank(&mut out, open + 1, end - 1);
                cut = true;
            }
            // a closing `else { ... }` runs only when no command matched
            if !sub_chains.contains(&chain_of[k]) {
                continue;
            }
            if let Some(em) = rx!(r"^\s*else\s*\{").find(&text[end..]) {
                let eopen = end + em.end - 1;
                let eend = close_of(b, eopen)?;
                blank(&mut out, eopen + 1, eend - 1);
                cut = true;
            }
        }
    }
    if !cut {
        return None;
    }
    let pruned = String::from_utf8(out).ok()?;
    // one subject decides, and what is left must not name another command as a word of its own
    // (a call that starts the program over)
    subjects.dedup();
    if subjects.len() != 1 {
        return None;
    }
    let bare = rx!(r#"\bcase\s+['"][\w-]+['"]\s*:|===?\s*['"][\w-]+['"]"#).replace_all(&pruned, |_| String::new());
    if others.iter().any(|o| bare.contains(&format!("'{o}'")) || bare.contains(&format!("\"{o}\""))) {
        return None;
    }
    // top-level functions nothing left in the file names
    let def = rx!(r"(?m)^(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(|^(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:function\b|\([^)]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>)");
    let pb = pruned.as_bytes();
    let mut defs: Vec<(String, usize, usize)> = Vec::new();
    for m in def.find_all(&pruned) {
        let name = m.first_group().unwrap_or("").to_string();
        let Some(open) = pruned[m.end..].find('{').map(|o| m.end + o) else { continue };
        // an arrow function with no block has no body to cut
        if pruned[m.end..open].contains('\n') && !pruned[m.end..open].trim().is_empty() {
            continue;
        }
        let Some(end) = close_of(pb, open) else { return None };
        if defs.last().map(|(_, _, z)| m.start >= *z).unwrap_or(true) {
            defs.push((name, m.start, end));
        }
    }
    let mut reached = String::new();
    let mut at = 0;
    for (_, a, z) in &defs {
        reached.push_str(&pruned[at..*a]);
        at = *z;
    }
    reached.push_str(&pruned[at..]);
    let mut reached = unquoted(&reached);
    let mut live = vec![false; defs.len()];
    loop {
        let mut grew = false;
        for (d, (name, a, z)) in defs.iter().enumerate() {
            if !live[d] && word_in(&reached, name) {
                live[d] = true;
                reached.push('\n');
                reached.push_str(&unquoted(&pruned[*a..*z]));
                grew = true;
            }
        }
        if !grew {
            break;
        }
    }
    let mut out = pruned.clone().into_bytes();
    for (d, (_, a, z)) in defs.iter().enumerate() {
        if !live[d] {
            blank(&mut out, *a, *z);
        }
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const PY: &str = "import argparse\nimport anthropic\n\ndef triage(body):\n    return anthropic.Anthropic().messages.create(messages=[body])\n\ndef publish(path):\n    import subprocess\n    subprocess.run(['gh', 'pr', 'create'])\n\ndef main():\n    p = argparse.ArgumentParser()\n    s = p.add_subparsers(dest='command')\n    s.add_parser('triage')\n    s.add_parser('publish')\n    args = p.parse_args()\n    if args.command == 'triage':\n        triage('x')\n    elif args.command == 'publish':\n        publish('y')\n    else:\n        p.print_help()\n\nif __name__ == '__main__':\n    main()\n";

    #[test]
    fn python_keeps_one_branch_and_what_it_reaches() {
        let t = only(PY, "py", "publish").unwrap();
        assert!(!t.contains("anthropic.Anthropic()"));
        assert!(t.contains("subprocess.run"));
        assert_eq!(t.split('\n').count(), PY.split('\n').count());
        let t = only(PY, "py", "triage").unwrap();
        assert!(t.contains("anthropic.Anthropic()"));
        assert!(!t.contains("subprocess.run"));
    }

    #[test]
    fn python_unknown_word_or_dynamic_dispatch_leaves_the_file_whole() {
        assert!(only(PY, "py", "deploy").is_none());
        let dynamic = PY.replace("    if args.command == 'triage':", "    getattr(self, args.command)()\n    if args.command == 'triage':");
        assert!(only(&dynamic, "py", "publish").is_none());
    }

    #[test]
    fn python_shared_helper_stays() {
        let shared = PY.replace("def publish(path):\n", "def publish(path):\n    triage(path)\n");
        let t = only(&shared, "py", "publish").unwrap();
        assert!(t.contains("anthropic.Anthropic()"));
    }

    const JS: &str = "const { execSync } = require('child_process');\nasync function triage() {\n  const r = await fetch('https://api.openai.com/v1/chat/completions');\n  return r;\n}\nfunction publish() {\n  execSync('gh pr create');\n}\nconst cmd = process.argv[2];\nswitch (cmd) {\n  case 'triage':\n    triage();\n    break;\n  case 'publish':\n    publish();\n    break;\n  default:\n    console.log('usage');\n}\n";

    #[test]
    fn javascript_switch() {
        let t = only(JS, "js", "publish").unwrap();
        assert!(!t.contains("api.openai.com"));
        assert!(t.contains("gh pr create"));
        assert_eq!(t.len(), JS.len());
        let t = only(JS, "js", "triage").unwrap();
        assert!(t.contains("api.openai.com"));
        assert!(!t.contains("gh pr create"));
    }

    #[test]
    fn javascript_fallthrough_leaves_the_file_whole() {
        let through = JS.replace("    triage();\n    break;\n", "    triage();\n");
        assert!(only(&through, "js", "publish").is_none());
    }
}
