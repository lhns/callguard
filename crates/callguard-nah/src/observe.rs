//! nah's host observation, with one change: the git state of a repository
//! whose own config defines a filter driver is observed with those drivers
//! switched off, because the `git status` nah runs would otherwise run the
//! driver's command (a shell command in `.git/config`) before any verdict.
//!
//! The same goes for a submodule's own filters, which no top-level listing
//! shows: a repository with a gitlink is observed without entering submodule
//! work trees (`--ignore-submodules=dirty`).
//!
//! nah-observe's git calls cannot take extra options and strip `GIT_*`
//! from their environment, so for such a repository the `GitState` queries are
//! answered here by the same git commands plus the overrides, and everything
//! else by nah-observe. A repository without filter drivers, or in a scope
//! callguard does not list, goes straight to nah-observe. If the config cannot
//! be listed, the observation is refused: it comes back as an error, so
//! coverage is partial and no allow rule can match.
//!
//! A recursive read (`grep -r .`, an unmatched glob that stands for the
//! working directory) makes nah-observe open every file below it for its link
//! count, which takes seconds in a large tree on a host with a file scanner.
//! That walk gets [`WALK_BUDGET`]; past it the snapshot is reported incomplete,
//! the same answer nah gets from a tree beyond its own entry limit.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use callguard::gitfilter;
use callguard::hostmeta::{ExitFailure, exec_runner_without_git_env as run};
use nah_proto::ctx::{AbsolutePath, Platform};
use nah_proto::observation::{
    DescendantObservation, GitStateObservation, GitUntrackedObservation, MAX_GIT_STATE_ENTRIES,
    Observation, ObservationFact, ObservationFailure, ObservationQuery, ObservationRequest,
    ObservationValue, Observed,
};

/// nah-observe's own limit per git call.
const GIT_TIMEOUT: Duration = Duration::from_millis(500);
const STATUS_MAX_BYTES: usize = 1024 * 1024;
const INDEX_MAX_BYTES: usize = 32 * 1024 * 1024;

/// Variables that point git at a repository other than the one found from the
/// directory it runs in.
const REDIRECTING_VARIABLES: [&str; 4] = [
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_COMMON_DIR",
];

pub(crate) fn host_platform() -> Platform {
    if cfg!(windows) {
        Platform::Windows
    } else if cfg!(target_os = "macos") {
        Platform::Macos
    } else {
        Platform::Linux
    }
}

/// The most time the descendant walks of one request may take.
const WALK_BUDGET: Duration = Duration::from_millis(400);

/// Answers `request` for nah. `warnings` collects what the caller should tell
/// the user.
pub(crate) fn observe(
    request: &ObservationRequest,
    warnings: &RefCell<Vec<String>>,
) -> Result<Observation, String> {
    observe_bounded(request, warnings, WALK_BUDGET)
}

fn walks(q: &ObservationQuery) -> bool {
    matches!(
        q,
        ObservationQuery::Path {
            inspect_descendants: true,
            ..
        }
    )
}

/// [`observe_all`] with the descendant walks held to `budget`. The request is
/// answered without the walks first; the walks run on their own thread with the
/// working directory, roots and guards they need, and a walk that is not back in time leaves its
/// path's snapshot incomplete (an empty list, with entries unlisted).
fn observe_bounded(
    request: &ObservationRequest,
    warnings: &RefCell<Vec<String>>,
    budget: Duration,
) -> Result<Observation, String> {
    let walking: Vec<&ObservationQuery> = request.queries().iter().filter(|q| walks(q)).collect();
    if walking.is_empty() {
        return observe_all(request, warnings);
    }
    let light: Vec<ObservationQuery> = request
        .queries()
        .iter()
        .map(|q| match q {
            ObservationQuery::Path {
                key,
                requested,
                cwd_key,
                symlink_traversal,
                ..
            } if walks(q) => ObservationQuery::Path {
                key: key.clone(),
                requested: requested.clone(),
                cwd_key: cwd_key.clone(),
                inspect_descendants: false,
                symlink_traversal: *symlink_traversal,
            },
            other => other.clone(),
        })
        .collect();
    let light = ObservationRequest::new(request.version(), request.request_id(), light)
        .map_err(|e| e.to_string())?;
    let answered = observe_all(&light, warnings)?;

    let heavy: Vec<ObservationQuery> = request
        .queries()
        .iter()
        .filter(|q| {
            walks(q)
                || matches!(
                    q,
                    ObservationQuery::Cwd { .. }
                        | ObservationQuery::Roots { .. }
                        | ObservationQuery::ProjectGuards { .. }
                )
        })
        .cloned()
        .collect();
    let heavy = ObservationRequest::new(request.version(), request.request_id(), heavy)
        .map_err(|e| e.to_string())?;
    let (tx, rx) = mpsc::channel();
    let spawned = std::thread::Builder::new()
        .name("callguard-walk".into())
        .spawn(move || {
            let _ = tx.send(nah_observe::fulfill_observation_request(&heavy));
        });
    let walked = match spawned {
        Ok(_) => rx.recv_timeout(budget).ok().and_then(Result::ok),
        Err(_) => None,
    };
    let mut facts = Vec::new();
    for fact in answered.facts() {
        let Some(q) = walking.iter().find(|q| q.key() == fact.query().key()) else {
            facts.push(fact.clone());
            continue;
        };
        let full = walked.as_ref().and_then(|w| {
            w.facts()
                .iter()
                .find(|f| f.query().key() == q.key())
                .map(|f| f.value().clone())
        });
        let value = match (full, fact.value()) {
            (Some(v), _) => v,
            (
                None,
                ObservationValue::Path {
                    observed: Observed::Ok { value },
                },
            ) => {
                let cut = DescendantObservation::new(Vec::new(), false)
                    .map_err(|e| e.to_string())?
                    .with_unlisted_entries();
                ObservationValue::Path {
                    observed: Observed::Ok {
                        value: value.clone().with_descendants(cut),
                    },
                }
            }
            (None, other) => other.clone(),
        };
        facts.push(ObservationFact::new((*q).clone(), value).map_err(|e| e.to_string())?);
    }
    Observation::new(request.version(), request.request_id(), facts).map_err(|e| e.to_string())
}

fn observe_all(
    request: &ObservationRequest,
    warnings: &RefCell<Vec<String>>,
) -> Result<Observation, String> {
    let git_queries: Vec<&ObservationQuery> = request
        .queries()
        .iter()
        .filter(|q| matches!(q, ObservationQuery::GitState { .. }))
        .collect();
    if git_queries.is_empty() {
        return nah_observe::fulfill_observation_request(request).map_err(|e| e.to_string());
    }
    // What each repository directory needs: nothing, our own observation (with
    // filter overrides, and without entering submodules) or a refusal.
    let mut plans: BTreeMap<String, Result<Plan, String>> = BTreeMap::new();
    for q in &git_queries {
        if let ObservationQuery::GitState { requested, .. } = q {
            plans
                .entry(requested.clone())
                .or_insert_with(|| plan(requested));
        }
    }
    if plans.values().all(|p| matches!(p, Ok(p) if p.is_plain())) {
        return nah_observe::fulfill_observation_request(request).map_err(|e| e.to_string());
    }

    // Everything but the git state goes to nah-observe.
    let rest: Vec<ObservationQuery> = request
        .queries()
        .iter()
        .filter(|q| !matches!(q, ObservationQuery::GitState { .. }))
        .cloned()
        .collect();
    let reduced = ObservationRequest::new(request.version(), request.request_id(), rest)
        .map_err(|e| e.to_string())?;
    let observed = nah_observe::fulfill_observation_request(&reduced).map_err(|e| e.to_string())?;
    let mut facts: Vec<ObservationFact> = observed.facts().to_vec();
    for q in git_queries {
        let ObservationQuery::GitState {
            requested,
            inspect_untracked,
            ..
        } = q
        else {
            continue;
        };
        let value = match &plans[requested] {
            Ok(p) => git_state(requested, *inspect_untracked, p),
            Err(why) => {
                let note = format!("nah: git state not observed, filter drivers unreadable: {why}");
                if !warnings.borrow().contains(&note) {
                    warnings.borrow_mut().push(note);
                }
                Observed::Error {
                    error: ObservationFailure::Unavailable,
                }
            }
        };
        facts.push(
            ObservationFact::new(q.clone(), ObservationValue::GitState { observed: value })
                .map_err(|e| e.to_string())?,
        );
    }
    Observation::new(request.version(), request.request_id(), facts).map_err(|e| e.to_string())
}

/// How to observe the git state of one repository.
struct Plan {
    /// `-c filter.<name>....=` pairs for the repository's own filter drivers.
    overrides: Vec<String>,
    /// The index holds a gitlink: do not enter submodule work trees.
    gitlinks: bool,
}

impl Plan {
    /// nah-observe can answer as it is.
    fn is_plain(&self) -> bool {
        self.overrides.is_empty() && !self.gitlinks
    }
}

fn plan(dir: &str) -> Result<Plan, String> {
    let deadline = Instant::now() + GIT_TIMEOUT;
    // Two git calls that do not depend on each other: run them together, as
    // git is slow to start on Windows.
    let (overrides, gitlinks) = std::thread::scope(|s| {
        let links = s.spawn(|| gitfilter::has_gitlinks(&run, dir, deadline));
        let overrides = gitfilter::overrides(&run, dir, deadline);
        (
            overrides,
            links
                .join()
                .unwrap_or_else(|_| Err("git thread panicked".into())),
        )
    });
    match (overrides, gitlinks) {
        (Ok(overrides), Ok(gitlinks)) => Ok(Plan {
            overrides,
            gitlinks,
        }),
        (o, g) => {
            // Outside a work tree (no repository, a bare one, a directory that
            // does not exist) `git status` cannot run a filter, and the
            // listings fail on their own; that is no refusal. Anything else,
            // such as a corrupt index inside a work tree, still is. (A corrupt
            // index and a missing repository both exit 128, so the exit code
            // cannot tell them apart.)
            if !outside_work_tree(&probe_work_tree(dir, deadline)) {
                Err(o.err().or(g.err()).unwrap_or_default())
            } else {
                Ok(Plan {
                    overrides: Vec::new(),
                    gitlinks: false,
                })
            }
        }
    }
}

/// Whether `dir` is outside any work tree, from the answer of `git rev-parse
/// --is-inside-work-tree`. Only an answer counts: git ran and said no (output
/// other than `true`, or a real nonzero exit), or there is no git at all (not
/// found), so nothing can run a filter. Any other failure, a timeout above all,
/// is no answer, and the observation stays refused.
fn outside_work_tree(answer: &std::io::Result<Vec<u8>>) -> bool {
    match answer {
        Ok(out) => String::from_utf8_lossy(out).trim() != "true",
        Err(e) => ExitFailure::code_of(e).is_some() || e.kind() == std::io::ErrorKind::NotFound,
    }
}

fn probe_work_tree(dir: &str, deadline: Instant) -> std::io::Result<Vec<u8>> {
    run(
        &[],
        "git",
        &["-C", dir, "rev-parse", "--is-inside-work-tree"],
        deadline.max(Instant::now() + GIT_TIMEOUT),
    )
}

fn unavailable<T>() -> Observed<T> {
    Observed::Error {
        error: ObservationFailure::Unavailable,
    }
}

fn timeout_or_unavailable<T>(e: &std::io::Error) -> Observed<T> {
    Observed::Error {
        error: if e.kind() == std::io::ErrorKind::TimedOut {
            ObservationFailure::Timeout
        } else {
            ObservationFailure::Unavailable
        },
    }
}

fn absolute(path: &Path) -> Option<AbsolutePath> {
    let canon = std::fs::canonicalize(path).ok()?;
    let text = canon.to_str()?;
    let platform = host_platform();
    let text = if platform == Platform::Windows {
        nah_observe::normalize_windows_observed_path(text)
    } else {
        text.to_owned()
    };
    AbsolutePath::new(platform, text).ok()
}

/// nah-observe's `observe_git_state`, with `overrides` (`-c` pairs) before
/// `status`.
fn git_state(
    directory: &str,
    inspect_untracked: bool,
    plan: &Plan,
) -> Observed<GitStateObservation> {
    if REDIRECTING_VARIABLES
        .iter()
        .any(|name| std::env::var_os(name).is_some())
    {
        return unavailable();
    }
    let git = |args: &[&str], max: usize, dir: &str| -> std::io::Result<Vec<u8>> {
        let mut all = vec!["-C", dir];
        all.extend_from_slice(args);
        let out = run(&[], "git", &all, Instant::now() + GIT_TIMEOUT)?;
        if out.len() > max {
            return Err(std::io::Error::other("too much output"));
        }
        Ok(out)
    };
    let top_level = match git(
        &["rev-parse", "--show-toplevel"],
        STATUS_MAX_BYTES,
        directory,
    ) {
        Ok(out) => String::from_utf8(out)
            .ok()
            .map(|t| t.trim_end_matches(['\r', '\n']).to_owned())
            .filter(|t| !t.is_empty() && !t.contains(['\r', '\n']))
            .and_then(|t| absolute(Path::new(&t))),
        Err(e) if ExitFailure::code_of(&e).is_some() => None,
        Err(e) => return timeout_or_unavailable(&e),
    };
    let Some(top_level) = top_level else {
        return unavailable();
    };
    let mut args: Vec<&str> = vec!["--no-optional-locks", "-c", "core.fsmonitor=false"];
    args.extend(plan.overrides.iter().map(String::as_str));
    // nah looks into submodules (`none`); with a gitlink that would run the
    // submodule's own filters, so only the recorded commit is compared.
    let submodules = if plan.gitlinks {
        gitfilter::IGNORE_SUBMODULE_WORKTREES
    } else {
        "--ignore-submodules=none"
    };
    args.extend(["status", "--porcelain=v1", "-z", submodules]);
    args.extend(if inspect_untracked {
        ["--untracked-files=normal", "--ignored=matching"]
    } else {
        ["--untracked-files=no", "--ignored=no"]
    });
    let entries = match git(&args, STATUS_MAX_BYTES, directory) {
        Ok(out) => out,
        Err(e) => return timeout_or_unavailable(&e),
    };
    let Ok(entries) = String::from_utf8(entries) else {
        return Observed::Error {
            error: ObservationFailure::NonUnicode,
        };
    };
    let (mut tracked_changes, mut untracked, mut ignored) = (false, Vec::new(), Vec::new());
    let mut fields = entries.split_terminator('\0');
    while let Some(entry) = fields.next() {
        let Some((state, path)) = entry.split_at_checked(3) else {
            return unavailable();
        };
        match state {
            "?? " => untracked.push(path.to_owned()),
            "!! " => ignored.push(path.to_owned()),
            _ => {
                tracked_changes = true;
                // A rename or copy is followed by the path it came from.
                if state.starts_with(['R', 'C']) {
                    fields.next();
                }
            }
        }
    }
    if untracked.len() > MAX_GIT_STATE_ENTRIES || ignored.len() > MAX_GIT_STATE_ENTRIES {
        return unavailable();
    }
    // Status does not look at a file the index marks assume-unchanged or
    // skip-worktree, yet a checkout or reset overwrites an edit to one.
    if !tracked_changes {
        let top = top_level.as_str().to_owned();
        tracked_changes = match git(&["ls-files", "-v", "-z"], INDEX_MAX_BYTES, &top) {
            Ok(index) => index.split(|b| *b == 0).any(|entry| {
                entry
                    .first()
                    .is_some_and(|tag| tag.is_ascii_lowercase() || *tag == b'S')
            }),
            Err(e) => return timeout_or_unavailable(&e),
        };
    }
    let stash_entries = match git(
        &["rev-parse", "--verify", "--quiet", "refs/stash"],
        STATUS_MAX_BYTES,
        directory,
    ) {
        Ok(_) => true,
        Err(e) if ExitFailure::code_of(&e) == Some(1) => false,
        Err(e) => return timeout_or_unavailable(&e),
    };
    let state = GitStateObservation::new(top_level, tracked_changes, stash_entries);
    if !inspect_untracked {
        return Observed::Ok { value: state };
    }
    match GitUntrackedObservation::new(untracked, ignored) {
        Ok(u) => Observed::Ok {
            value: state.with_untracked(u),
        },
        Err(_) => unavailable(),
    }
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::*;
    use nah_proto::ctx::SchemaVersion;
    use nah_proto::observation::SymlinkTraversal;

    fn walk_request(dir: &std::path::Path) -> ObservationRequest {
        let cwd = absolute(dir).unwrap();
        ObservationRequest::new(
            SchemaVersion::V1,
            "r",
            vec![
                ObservationQuery::Cwd {
                    key: "cwd".into(),
                    requested: cwd.clone(),
                },
                ObservationQuery::Roots {
                    key: "roots".into(),
                    cwd_key: "cwd".into(),
                },
                ObservationQuery::ProjectGuards {
                    key: "pg".into(),
                    roots_key: "roots".into(),
                },
                ObservationQuery::Path {
                    key: "p".into(),
                    requested: cwd.as_str().to_owned(),
                    cwd_key: "cwd".into(),
                    inspect_descendants: true,
                    symlink_traversal: SymlinkTraversal::None,
                },
            ],
        )
        .unwrap()
    }

    fn descendants_of(o: &Observation) -> DescendantObservation {
        let fact = o.facts().iter().find(|f| f.query().key() == "p").unwrap();
        match fact.value() {
            ObservationValue::Path {
                observed: Observed::Ok { value },
            } => value.descendants().cloned().expect("a snapshot"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_walk_in_time_is_complete_and_one_out_of_time_is_cut_not_missing() {
        let dir = std::env::temp_dir().join(format!("cg-walk-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("sub/a.txt"), "x").unwrap();
        let req = walk_request(&dir);
        let warnings = RefCell::new(Vec::new());
        let d = descendants_of(&observe_bounded(&req, &warnings, Duration::from_secs(30)).unwrap());
        assert!(d.complete());
        assert_eq!(d.paths().len(), 1);
        // Whatever the race with the thread, a snapshot is there, and when it
        // is not the whole one it says so.
        let d = descendants_of(&observe_bounded(&req, &warnings, Duration::ZERO).unwrap());
        assert!(d.complete() || (d.unlisted_entries() && d.paths().is_empty()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn git(dir: &std::path::Path, args: &[&str]) {
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?}: {out:?}");
    }

    /// A repo with an embedded repository `sub`; returns the repo.
    fn with_gitlink(root: &std::path::Path) -> std::path::PathBuf {
        let repo = root.join("repo");
        let sub = repo.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        for d in [&repo, &sub] {
            git(d, &["init", "-q", "."]);
            git(d, &["config", "user.email", "a@b.example"]);
            git(d, &["config", "user.name", "a"]);
            std::fs::write(d.join("f.txt"), "one\n").unwrap();
            git(d, &["add", "f.txt"]);
            git(d, &["commit", "-qm", "one"]);
        }
        git(&repo, &["add", "sub"]);
        git(&repo, &["commit", "-qm", "sub"]);
        repo
    }

    fn tracked_changes(repo: &std::path::Path) -> bool {
        let plan = Plan {
            overrides: Vec::new(),
            gitlinks: true,
        };
        match git_state(repo.to_str().unwrap(), false, &plan) {
            Observed::Ok { value } => value.tracked_changes(),
            Observed::Error { error } => panic!("not observed: {error:?}"),
        }
    }

    #[test]
    fn a_gitlink_is_planned_and_a_changed_submodule_commit_is_a_tracked_change() {
        let dir = tempfile::tempdir().unwrap();
        let repo = with_gitlink(dir.path());
        let p = plan(repo.to_str().unwrap()).unwrap();
        assert!(p.gitlinks && !p.is_plain());
        assert!(!tracked_changes(&repo), "a fresh repo has no changes");

        // A dirty submodule work tree is not entered: not a tracked change.
        std::fs::write(repo.join("sub/f.txt"), "dirty\n").unwrap();
        assert!(!tracked_changes(&repo));

        // A new commit in the submodule moves the recorded gitlink: it is one.
        git(&repo.join("sub"), &["commit", "-qam", "two"]);
        assert!(tracked_changes(&repo));
    }

    #[test]
    fn outside_a_work_tree_the_plan_is_plain_and_not_a_refusal() {
        let dir = tempfile::tempdir().unwrap();
        // An empty directory, a bare repository and a directory that is not there.
        let empty = dir.path().join("empty");
        std::fs::create_dir_all(&empty).unwrap();
        let bare = dir.path().join("bare");
        std::fs::create_dir_all(&bare).unwrap();
        git(&bare, &["init", "-q", "--bare", "."]);
        let missing = dir.path().join("missing");
        for d in [&empty, &bare, &missing] {
            let p = plan(d.to_str().unwrap())
                .unwrap_or_else(|e| panic!("{}: refused: {e}", d.display()));
            assert!(p.is_plain(), "{}", d.display());
        }
    }

    #[test]
    fn a_corrupt_index_inside_a_work_tree_is_still_refused() {
        let dir = tempfile::tempdir().unwrap();
        let repo = with_gitlink(dir.path());
        std::fs::write(repo.join(".git/index"), b"not an index").unwrap();
        let err = plan(repo.to_str().unwrap()).err().expect("refused");
        assert!(err.contains("git"), "{err}");
    }

    #[test]
    fn only_an_answer_from_git_means_outside_a_work_tree() {
        use std::io::{Error, ErrorKind};
        let ok = |s: &str| Ok(s.as_bytes().to_vec());
        // Git ran and said so.
        assert!(!outside_work_tree(&ok("true
")));
        assert!(outside_work_tree(&ok("false
")));
        assert!(outside_work_tree(&ok("")));
        // A real nonzero exit: git ran and found no work tree.
        let exit = |code| Err(Error::other(ExitFailure::new("git", code)));
        assert!(outside_work_tree(&exit(Some(128))));
        assert!(outside_work_tree(&exit(Some(1))));
        // No git to run, and nah-observe finds none either.
        assert!(outside_work_tree(&Err(Error::new(
            ErrorKind::NotFound,
            "no git"
        ))));
        // No answer: a timeout, a signal, anything else is a refusal.
        assert!(!outside_work_tree(&Err(Error::new(
            ErrorKind::TimedOut,
            "deadline exceeded"
        ))));
        assert!(!outside_work_tree(&exit(None)));
        assert!(!outside_work_tree(&Err(Error::other(
            "output pipe stayed open"
        ))));
        assert!(!outside_work_tree(&Err(Error::new(
            ErrorKind::PermissionDenied,
            "x"
        ))));
    }

    #[test]
    fn a_plain_repo_is_left_to_nah_observe() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("plain");
        std::fs::create_dir_all(&repo).unwrap();
        git(&repo, &["init", "-q", "."]);
        assert!(plan(repo.to_str().unwrap()).unwrap().is_plain());
    }
}
