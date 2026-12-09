//! A second scan in the same process sees the files as they are now, not as an earlier scan
//! read them.

use std::path::Path;

fn write(p: &Path, s: &str) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, s).unwrap();
}

fn workflow(mode: &str) -> String {
    format!(
        "on: issue_comment\npermissions: {{contents: write, pull-requests: write}}\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - env:\n          MODE: {mode}\n        run: bash scripts/x.sh \"${{{{ github.event.comment.body }}}}\"\n"
    )
}

fn repo(dir: &Path, mode: &str, script: &str) {
    write(&dir.join(".git/HEAD"), "ref: refs/heads/main\n");
    write(&dir.join(".github/workflows/a.yml"), &workflow(mode));
    write(&dir.join("scripts/x.sh"), script);
}

fn rules(dir: &Path) -> Vec<(String, String, usize)> {
    let (_, found) = agentsink::scan(dir, &agentsink::Options::default());
    found.iter().map(|f| (f.rule.to_string(), f.file.clone(), f.line)).collect()
}

#[test]
fn a_second_scan_reads_the_files_again() {
    let base = std::env::temp_dir().join(format!("agentsink-rescan-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let (dir, fresh) = (base.join("a"), base.join("b"));
    let agent = "claude -p \"$1\" --dangerously-skip-permissions > out.txt\ngh pr comment 1 --body-file out.txt\n";
    repo(&dir, "one", "echo \"$1\"\n");
    let first = rules(&dir);
    repo(&dir, "two", agent);
    let second = rules(&dir);
    repo(&fresh, "two", agent);
    let other = rules(&fresh);
    let _ = std::fs::remove_dir_all(&base);
    assert_ne!(first, second, "the changed script was not read again");
    assert_eq!(second, other);
}
