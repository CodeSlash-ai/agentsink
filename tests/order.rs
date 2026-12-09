//! What a scan finds does not depend on which workflow file is analysed first: on several
//! threads that changes from run to run.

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
