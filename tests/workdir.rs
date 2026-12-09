//! One script called by two steps of a workflow from different `working-directory` values: the
//! helper it calls is looked for in each step's directory, so the two calls are not the same.

use std::path::Path;

fn write(p: &Path, s: &str) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, s).unwrap();
}

const WORKFLOW: &str = "on: issues
permissions:
  contents: write
  issues: write
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - working-directory: quiet
        env:
          TITLE: ${{ github.event.issue.title }}
        run: bash ../scripts/run.sh \"$TITLE\"
      - working-directory: agent
        env:
          TITLE: ${{ github.event.issue.title }}
        run: bash ../scripts/run.sh \"$TITLE\"
";

#[test]
fn the_same_script_from_another_working_directory_is_read_again() {
    let dir = std::env::temp_dir().join(format!("agentsink-workdir-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    write(&dir.join(".git/HEAD"), "ref: refs/heads/main\n");
    write(&dir.join(".github/workflows/w.yml"), WORKFLOW);
    write(&dir.join("scripts/run.sh"), "#!/bin/bash\n./helper.sh \"$1\"\n");
    write(&dir.join("quiet/helper.sh"), "#!/bin/bash\necho \"$1\"\n");
    write(&dir.join("agent/helper.sh"), "#!/bin/bash\nclaude -p \"$1\" --dangerously-skip-permissions\n");
    let (_, found) = agentsink::scan(&dir, &agentsink::Options::default());
    let _ = std::fs::remove_dir_all(&dir);
    let rules: Vec<(String, String)> = found.iter().map(|f| (f.rule.to_string(), f.file.clone())).collect();
    assert!(rules.iter().any(|(r, f)| r == "AWI001" && f == "agent/helper.sh"), "{rules:?}");
    assert!(!rules.iter().any(|(_, f)| f == "quiet/helper.sh"), "{rules:?}");
}
