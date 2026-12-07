//! agentsink: traces attacker-controlled text through AI agents in GitHub Actions workflows.

pub mod rx;
pub mod cache;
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

/// Repositories with at least this many workflow files are analysed on several threads.
const PARALLEL_FROM: usize = 24;

/// Scan a repository, or one workflow file inside it.
pub fn scan(path: &Path, opts: &Options) -> (engine::Analyzer, Vec<model::Finding>) {
    let path = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let root = opts.root.clone().unwrap_or_else(|| root_for(&path));
    let mut an = engine::Analyzer::new(&root, &opts.repos, opts.name.as_deref());
    an.follow_scripts = opts.follow_scripts;
    let files = if path.is_file() { vec![path] } else { an.workflow_files() };
    let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).min(16);
    if files.len() < PARALLEL_FROM || threads < 2 || std::env::var("AGENTSINK_THREADS").map(|v| v == "1").unwrap_or(false) {
        let findings = an.run(Some(files));
        return (an, findings);
    }
    // Many workflow files: each thread analyses every n-th one with its own analyzer.
    let called = an.called_workflows(&files);
    let (files, called, root_ref) = (&files, &called, &root);
    let parts: Vec<_> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..threads)
            .map(|i| {
                s.spawn(move || {
                    let mut part = engine::Analyzer::new(root_ref, &opts.repos, opts.name.as_deref());
                    part.follow_scripts = opts.follow_scripts;
                    let mine: Vec<PathBuf> = files.iter().skip(i).step_by(threads).cloned().collect();
                    part.run_part(&mine, called);
                    part.take()
                })
            })
            .collect();
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    });
    for (findings, unresolved, scanned, agent_steps) in parts {
        an.absorb(findings, unresolved, scanned, agent_steps);
    }
    let findings = an.sorted_findings();
    (an, findings)
}
