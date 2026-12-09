//! What a scan finds, and the order it lists it in, do not depend on which workflow file is
//! analysed first: on several threads that changes from run to run.

use agentsink::engine::Analyzer;
use agentsink::model::Finding;
use std::path::Path;

fn write(p: &Path, s: &str) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, s).unwrap();
}

fn workflow(script: &str) -> String {
    format!(
        "on: push\npermissions:\n  contents: write\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: ./scripts/{script}\n        env:\n          ANTHROPIC_API_KEY: ${{{{ secrets.ANTHROPIC_API_KEY }}}}\n"
    )
}

/// `y.sh` calls `d.sh`, which calls `y.sh` back and then writes commit messages to a file. Run
/// from `d.sh`, `y.sh` does nothing (the `d.sh` it calls is the one already running); run from
/// `s.sh` it leaves the file behind for the agent in `s.sh`.
fn repo(dir: &Path, first: &str, second: &str) {
    write(&dir.join(".git/HEAD"), "ref: refs/heads/main\n");
    write(&dir.join(".github/workflows/a.yml"), &workflow(first));
    write(&dir.join(".github/workflows/b.yml"), &workflow(second));
    write(&dir.join("scripts/d.sh"), "#!/bin/bash\n./scripts/y.sh\ngit log -5 --format=%B > notes.txt\n");
    write(&dir.join("scripts/y.sh"), "#!/bin/bash\necho y\n./scripts/d.sh\n");
    write(&dir.join("scripts/s.sh"), "#!/bin/bash\n./scripts/y.sh\nclaude -p \"$(cat notes.txt)\" --dangerously-skip-permissions\n");
}

fn rules(dir: &Path) -> Vec<(String, String, usize)> {
    let (_, found) = agentsink::scan(dir, &agentsink::Options::default());
    found.iter().map(|f| (f.rule.to_string(), f.file.clone(), f.line)).collect()
}

#[test]
fn a_script_that_did_nothing_under_one_caller_is_still_followed_under_another() {
    let base = std::env::temp_dir().join(format!("agentsink-order-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let (one, two) = (base.join("one"), base.join("two"));
    repo(&one, "d.sh", "s.sh");
    repo(&two, "s.sh", "d.sh");
    let (a, b) = (rules(&one), rules(&two));
    let _ = std::fs::remove_dir_all(&base);
    let agent = ("AWI001".to_string(), "scripts/s.sh".to_string(), 3);
    assert!(a.contains(&agent), "{a:?}");
    assert!(b.contains(&agent), "{b:?}");
}

fn finding(rule: &'static str) -> Finding {
    Finding {
        rule,
        severity: "medium",
        title: String::new(),
        file: ".github/workflows/t.yml".to_string(),
        line: 60,
        message: String::new(),
        path: Vec::new(),
        fix: String::new(),
        source: "configuration".to_string(),
        notes: Vec::new(),
        suppressed: None,
        confidence: "high",
        order: 0,
        first: (0, 0),
        anchor: String::new(),
    }
}

/// Two findings on one line from workflow 3, and one of them again from workflow 7, analysed by
/// two threads: the merged list is in the order one thread gives, whichever thread is taken in first.
#[test]
fn findings_on_one_line_keep_their_order_whichever_thread_is_merged_first() {
    let root = std::env::temp_dir();
    let part = |origin: usize, rules: &[&'static str]| {
        let an = Analyzer::new(&root, &[], None);
        an.origin.set(origin);
        for r in rules {
            let mut f = finding(r);
            f.order = origin;
            an.keep(f);
        }
        an.take()
    };
    let merged = |parts: Vec<(Vec<Finding>, std::collections::BTreeSet<String>, Vec<String>, usize)>| {
        let an = Analyzer::new(&root, &[], None);
        for (f, u, s, n) in parts {
            an.absorb(f, u, s, n);
        }
        an.sorted_findings().iter().map(|f| f.rule).collect::<Vec<_>>()
    };
    let one = Analyzer::new(&root, &[], None);
    for (origin, rules) in [(3, &["AWI001", "AWI102"][..]), (7, &["AWI102"][..])] {
        one.origin.set(origin);
        for r in rules {
            let mut f = finding(r);
            f.order = origin;
            one.keep(f);
        }
    }
    let alone: Vec<&str> = one.sorted_findings().iter().map(|f| f.rule).collect();
    assert_eq!(alone, ["AWI001", "AWI102"]);
    assert_eq!(merged(vec![part(3, &["AWI001", "AWI102"]), part(7, &["AWI102"])]), alone);
    assert_eq!(merged(vec![part(7, &["AWI102"]), part(3, &["AWI001", "AWI102"])]), alone);
}
