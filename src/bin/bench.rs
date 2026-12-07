//! Compare scanners.
//!
//!   agentsink-bench cases  [--tool NAME=COMMAND]...          labelled fixtures in tests/fixtures
//!   agentsink-bench corpus DIR [--tool NAME=COMMAND]...      every repository folder inside DIR
//!   agentsink-bench sinks  --bin-dir DIR                     do the other scanners point at the sink?
//!
//! A case counts as flagged when the scanner exits 1 at its "high" threshold. agentsink is always
//! run; add others with --tool, where {path} is replaced by the case folder:
//!
//!   agentsink-bench cases \
//!     --tool ci-agent-audit="ci-agent-audit scan --fail-on high" \
//!     --tool agentic-actions-guard="agentic-actions-guard scan {path} --fail-on high"
//!
//! Each command runs with the case folder as its working directory.
//!
//! The fixtures were written alongside agentsink, so the `cases` table shows what each tool covers
//! on these patterns. It is not an independent benchmark.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn split(cmd: &str) -> Vec<String> {
    let (mut out, mut cur, mut quote, mut any) = (Vec::new(), String::new(), None::<char>, false);
    for c in cmd.chars() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => cur.push(c),
            None if c == '"' || c == '\'' => {
                quote = Some(c);
                any = true;
            }
            None if c.is_whitespace() => {
                if any || !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                    any = false;
                }
            }
            None => cur.push(c),
        }
    }
    if any || !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Exit status and standard output of a command, None on failure to start or after two minutes.
fn run(argv: &[String], cwd: &Path) -> Option<(i32, String)> {
    let out = std::env::temp_dir().join(format!("agentsink-bench-{}.out", std::process::id()));
    let file = std::fs::File::create(&out).ok()?;
    let mut child =
        Command::new(argv.first()?).args(&argv[1..]).current_dir(cwd).stdout(file).stderr(Stdio::null()).spawn().ok()?;
    let start = Instant::now();
    let status = loop {
        match child.try_wait().ok()? {
            Some(s) => break s,
            None if start.elapsed() > Duration::from_secs(120) => {
                child.kill().ok();
                child.wait().ok();
                return None;
            }
            None => std::thread::sleep(Duration::from_millis(5)),
        }
    };
    let text = String::from_utf8_lossy(&std::fs::read(&out).unwrap_or_default()).to_string();
    std::fs::remove_file(&out).ok();
    Some((status.code().unwrap_or(-1), text))
}

fn verdict(cmd: &str, case: &Path) -> String {
    let argv = split(&cmd.replace("{path}", &case.to_string_lossy()));
    match run(&argv, case) {
        Some((0, _)) => "clean".into(),
        Some((1, _)) => "flagged".into(),
        Some((n, _)) => format!("error (exit {n})"),
        None => "error (not run)".into(),
    }
}

fn own_binary() -> String {
    let exe = std::env::current_exe().unwrap();
    exe.with_file_name("agentsink").to_string_lossy().to_string()
}

fn fixtures() -> PathBuf {
    let here = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests").join("fixtures");
    if here.is_dir() {
        here
    } else {
        PathBuf::from("tests/fixtures")
    }
}

fn tools_from(args: &[String]) -> Result<Vec<(String, String)>, String> {
    let mut tools = vec![("agentsink".to_string(), format!("'{}' scan {{path}} --fail-on high", own_binary()))];
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--tool" {
            let v = it.next().ok_or("--tool needs NAME=COMMAND")?;
            let (n, c) = v.split_once('=').ok_or("--tool needs NAME=COMMAND")?;
            tools.push((n.to_string(), c.to_string()));
        }
    }
    Ok(tools)
}

fn pad(s: &str, w: usize) -> String {
    format!("{s:<w$}")
}

fn cases(args: &[String]) -> Result<(), String> {
    let tools = tools_from(args)?;
    let fix = fixtures();
    let text = std::fs::read_to_string(fix.join("expected.json")).map_err(|e| e.to_string())?;
    let expected: serde_json::Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let mut names: Vec<&String> = expected.as_object().ok_or("bad expected.json")?.keys().collect();
    names.sort();
    let width = names.iter().map(|n| n.len()).max().unwrap_or(4) + 2;
    // caught, missed, false alarms, errors
    let mut score = vec![[0usize; 4]; tools.len()];
    println!("{}{}{}", pad("case", width), pad("truth", 12), tools.iter().map(|(t, _)| pad(t, 24)).collect::<String>());
    for case in names {
        let vulnerable = expected[case]["vulnerable"].as_bool().unwrap_or(false);
        let mut row = pad(case, width) + &pad(if vulnerable { "vulnerable" } else { "safe" }, 12);
        for (i, (_, cmd)) in tools.iter().enumerate() {
            let got = verdict(cmd, &fix.join(case));
            row += &pad(&got, 24);
            if got.starts_with("error") {
                score[i][3] += 1;
            } else if vulnerable {
                score[i][if got == "flagged" { 0 } else { 1 }] += 1;
            } else if got == "flagged" {
                score[i][2] += 1;
            }
        }
        println!("{}", row.trim_end());
    }
    println!();
    for ((t, _), s) in tools.iter().zip(&score) {
        println!("{t}: caught {}, missed {}, false alarms {}, errors {}", s[0], s[1], s[2], s[3]);
    }
    Ok(())
}

fn corpus(args: &[String]) -> Result<(), String> {
    let dir = args.first().filter(|a| !a.starts_with("--")).ok_or("corpus needs a folder")?;
    let tools = tools_from(&args[1..])?;
    let mut repos: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| format!("{dir}: {e}"))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_dir())
        .filter_map(|p| std::fs::canonicalize(p).ok())
        .collect();
    repos.sort();
    for (t, cmd) in &tools {
        let start = Instant::now();
        let (mut flagged, mut errors) = (0, 0);
        for r in &repos {
            match verdict(cmd, r).as_str() {
                "flagged" => flagged += 1,
                "clean" => {}
                _ => errors += 1,
            }
        }
        println!(
            "{t}: fails {flagged} of {} repositories at high, {errors} errors, {:.2} s",
            repos.len(),
            start.elapsed().as_secs_f64()
        );
    }
    Ok(())
}

fn lines_from(argv: &[&str], case: &Path, file_key: &str, line_key: &str) -> Vec<(String, i64)> {
    let argv: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
    let Some((_, text)) = run(&argv, case) else { return Vec::new() };
    let Ok(doc) = serde_json::from_str::<serde_json::Value>(&text) else { return Vec::new() };
    let base = |s: &str| s.rsplit('/').next().unwrap_or("").to_string();
    doc["findings"]
        .as_array()
        .map(|a| a.iter().map(|f| (base(f[file_key].as_str().unwrap_or("")), f[line_key].as_i64().unwrap_or(0))).collect())
        .unwrap_or_default()
}

/// For the fixtures where an agent's answer is executed, does each scanner point at the place
/// where that happens (up to three lines above it or one below), not only at the prompt?
fn sinks(args: &[String]) -> Result<(), String> {
    let bin = match args {
        [flag, dir, ..] if flag == "--bin-dir" => PathBuf::from(dir),
        _ => return Err("sinks needs --bin-dir DIR (where the other scanners are installed)".into()),
    };
    let fix = fixtures();
    let text = std::fs::read_to_string(fix.join("expected.json")).map_err(|e| e.to_string())?;
    let expected: serde_json::Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let mut names: Vec<&String> = expected
        .as_object()
        .ok_or("bad expected.json")?
        .iter()
        .filter(|(_, w)| w["rules"].as_array().map(|r| r.iter().any(|x| x == "AWI002")).unwrap_or(false))
        .map(|(k, _)| k)
        .collect();
    names.sort();
    println!("{}{}{}agentic-actions-guard", pad("case", 26), pad("sink", 22), pad("ci-agent-audit", 18));
    let (mut ci_hits, mut aag_hits) = (0, 0);
    for case in &names {
        let d = fix.join(case);
        let (_, findings) = agentsink::scan(&d, &agentsink::Options::default());
        let Some(sink) = findings.iter().find(|f| f.rule == "AWI002") else { continue };
        let want = (sink.file.rsplit('/').next().unwrap_or("").to_string(), sink.line as i64);
        // the step that holds the sink starts a few lines above it (`uses:`, `with:`, `script: |`)
        let near = |got: &[(String, i64)]| got.iter().any(|(f, l)| *f == want.0 && (-3..=1).contains(&(l - want.1)));
        let ci = near(&lines_from(
            &[&bin.join("ci-agent-audit").to_string_lossy(), "scan", "--format", "json", "--fail-on", "none"],
            &d,
            "file",
            "line",
        ));
        let aag =
            near(&lines_from(&[&bin.join("agentic-actions-guard").to_string_lossy(), "scan", ".", "--format", "json"], &d, "path", "line"));
        ci_hits += usize::from(ci);
        aag_hits += usize::from(aag);
        let yn = |b: bool| if b { "yes" } else { "no" };
        println!("{}{}{}{}", pad(case, 26), pad(&format!("{}:{}", want.0, want.1), 22), pad(yn(ci), 18), yn(aag));
    }
    let n = names.len();
    println!("\nsink located: agentsink {n}/{n} (by construction), ci-agent-audit {ci_hits}/{n}, agentic-actions-guard {aag_hits}/{n}");
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(|s| s.as_str()) {
        Some("cases") => cases(&args[1..]),
        Some("corpus") => corpus(&args[1..]),
        Some("sinks") => sinks(&args[1..]),
        _ => Err("usage: agentsink-bench cases|corpus|sinks ... (see the top of src/bin/bench.rs)".into()),
    };
    if let Err(e) = result {
        eprintln!("agentsink-bench: {e}");
        std::process::exit(2);
    }
}
