//! agentsink: traces attacker-controlled text through AI agents in GitHub Actions workflows.
//! GitLab CI and Azure Pipelines files are read too, experimentally (`gitlab.rs`, `azure.rs`).

pub mod rx;
pub mod azure;
pub mod baseline;
pub mod cache;
pub mod ci;
pub mod classic;
pub mod config;
pub mod engine;
pub mod expr;
pub mod ghaw;
pub mod gitlab;
pub mod model;
pub mod omap;
pub mod pins;
pub mod prof;
pub mod report;
pub mod scripts;
pub mod shell;
pub mod specs;
pub mod subcmd;
pub mod suggest;
pub mod yaml;

use std::path::{Path, PathBuf};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

fn root_for(path: &Path) -> PathBuf {
    let mut cur = Some(path);
    while let Some(p) = cur {
        // a repository of another CI system has no `.github`: its pipeline file marks the root
        if p.join(".github").is_dir() || p.join(".gitlab-ci.yml").is_file() || p.join("azure-pipelines.yml").is_file() || p.join(".azure-pipelines").is_dir() {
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
    /// Threads to analyse workflow files on. None: one per available CPU, at most MAX_THREADS.
    pub threads: Option<usize>,
}

impl Default for Options {
    fn default() -> Self {
        Options { root: None, repos: Vec::new(), name: None, follow_scripts: true, threads: None }
    }
}

/// Repositories with at least this many workflow files are analysed on several threads: two
/// already, since a repository of two large workflows waits on the slower one only.
const PARALLEL_FROM: usize = 2;
/// Most threads used unless --threads or AGENTSINK_THREADS asks for another number.
pub const MAX_THREADS: usize = 16;

/// Scan a repository, or one workflow file inside it.
///
/// Not reentrant: the caches its threads share are process-wide and each scan empties them when
/// it starts, so two scans must not run at the same time in one process (one after another is fine).
pub fn scan(path: &Path, opts: &Options) -> (engine::Analyzer, Vec<model::Finding>) {
    let path = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let root = opts.root.clone().unwrap_or_else(|| root_for(&path));
    // nothing from an earlier scan in this process: its files may have changed since
    cache::new_scan();
    let mut an = engine::Analyzer::new(&root, &opts.repos, opts.name.as_deref());
    an.follow_scripts = opts.follow_scripts;
    let files = {
        let _t = prof::phase("discover");
        if path.is_file() { vec![path.clone()] } else { an.workflow_files() }
    };
    // --threads, else AGENTSINK_THREADS, else one per CPU this process may use (the count respects
    // cgroup limits and CPU affinity) up to MAX_THREADS; never more threads than files
    let asked = opts.threads.or_else(|| std::env::var("AGENTSINK_THREADS").ok().and_then(|v| v.parse::<usize>().ok())).filter(|n| *n > 0);
    let threads = asked
        .unwrap_or_else(|| std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).min(MAX_THREADS))
        .min(files.len());
    if files.len() < PARALLEL_FROM || threads < 2 {
        let count = files.len();
        {
            let _t = prof::phase("analyse");
            an.run(Some(files));
        }
        {
            let _t = prof::phase("ci");
            ci::scan(&an, &path, count);
        }
        let _t = prof::phase("sort_anchor");
        let mut findings = an.sorted_findings();
        baseline::set_anchors(&root, &mut findings);
        return (an, findings);
    }
    // Many workflow files: each thread analyses every n-th one with its own analyzer.
    let called = {
        let _t = prof::phase("called_workflows");
        an.called_workflows(&files)
    };
    let analyse = prof::phase("analyse");
    // the largest files first, so that no thread starts a long file when the others are done
    let mut order: Vec<usize> = (0..files.len()).collect();
    let size = |i: &usize| std::fs::metadata(&files[*i]).map(|m| m.len()).unwrap_or(0);
    order.sort_by_cached_key(|i| std::cmp::Reverse(size(i)));
    let (files, called, root_ref, order) = (&files, &called, &root, &order);
    let next = std::sync::atomic::AtomicUsize::new(0);
    let next = &next;
    let parts: Vec<_> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..threads)
            .map(|i| {
                s.spawn(move || {
                    let mut part = engine::Analyzer::new(root_ref, &opts.repos, opts.name.as_deref());
                    part.follow_scripts = opts.follow_scripts;
                    // take the next file nobody has started: a thread that drew quick files does more of them
                    let _ = i;
                    loop {
                        let Some(&at) = order.get(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed)) else { break };
                        let file = &files[at];
                        part.run_part(std::slice::from_ref(file), called, at);
                    }
                    prof::flush();
                    part.take()
                })
            })
            .collect();
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    });
    drop(analyse);
    for (findings, unresolved, scanned, agent_steps) in parts {
        an.absorb(findings, unresolved, scanned, agent_steps);
    }
    // pipeline files of other CI systems (experimental), after the workflows
    {
        let _t = prof::phase("ci");
        ci::scan(&an, &path, files.len());
    }
    let _t = prof::phase("sort_anchor");
    let mut findings = an.sorted_findings();
    baseline::set_anchors(&root, &mut findings);
    (an, findings)
}
