//! agentsink: traces attacker-controlled text through AI agents in GitHub Actions workflows.

pub mod rx;
pub mod engine;
pub mod expr;
pub mod model;
pub mod omap;
pub mod report;
pub mod scripts;
pub mod shell;
pub mod specs;
pub mod yaml;

use std::path::{Path, PathBuf};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

fn root_for(path: &Path) -> PathBuf {
    let mut cur = Some(path);
    while let Some(p) = cur {
        if p.join(".github").is_dir() {
            return p.to_path_buf();
        }
        cur = p.parent();
    }
    if path.is_dir() {
        path.to_path_buf()
    } else {
        path.parent().unwrap_or(path).to_path_buf()
    }
}

pub struct Options {
    pub root: Option<PathBuf>,
    pub repos: Vec<(String, PathBuf)>,
    pub name: Option<String>,
    pub follow_scripts: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options { root: None, repos: Vec::new(), name: None, follow_scripts: true }
    }
}

/// Scan a repository, or one workflow file inside it.
pub fn scan(path: &Path, opts: &Options) -> (engine::Analyzer, Vec<model::Finding>) {
    let path = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let root = opts.root.clone().unwrap_or_else(|| root_for(&path));
    let mut an = engine::Analyzer::new(&root, &opts.repos, opts.name.as_deref());
    an.follow_scripts = opts.follow_scripts;
    let findings = an.run(if path.is_file() { Some(vec![path]) } else { None });
    (an, findings)
}
