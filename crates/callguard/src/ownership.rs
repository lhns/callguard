//! What a session, or one command, made itself.
//!
//! A deterministic rule that asks before `git worktree remove --force`, `git
//! reset --hard` or a force push is right about shared work and wrong about an
//! agent cleaning up its own scratch worktree or branch. The evidence that
//! something is the agent's own comes only from callguard's view of the
//! session's earlier tool calls (the requests the hook saw), never from agent
//! prose or tool results:
//!
//! - [`record`] reads what one call creates: `git worktree add`, `git clone`,
//!   branch creation, a file the Write tool writes. The Claude hook appends
//!   these to `<state dir>/callguard/sessions/<session_id>.jsonl` and loads them
//!   into [`Request::owned`](crate::schema::Request::owned) for the next call.
//! - [`analyze`] reads one command: what the same command made earlier in its
//!   own text (`T=$(mktemp -d)`, `mkdir`, `cat > f`, `git worktree add`), and
//!   whether the git operations in it touch only owned things.
//! - A path under the session's own Claude scratch directory is owned without
//!   a record.
//!
//! Nothing here widens beyond what the brief lists: a force push needs every
//! pushed ref named and owned, a discard needs a working directory inside an
//! owned path, a worktree removal needs every target owned. Whatever the small
//! parser does not account for (a substitution, `bash -c`, an unknown working
//! directory, a second command of the family that is not owned) leaves the rule
//! as it was.

use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::{Duration, SystemTime};

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::policy::{GIT_DISCARD_RE, GIT_FORCE_PUSH_RE};
use crate::rules::shell_text::{self, Stage, Tok, Word};
use crate::rules::{Env, KIND_SHELL, KIND_WRITE, builtin_regex, kind_of, removal};
use crate::schema::Request;

/// The directory name self-protection looks for.
pub(crate) const DIR_NAME: &str = "sessions";
const MAX_STATE_BYTES: u64 = 256 << 10;
const MAX_AGE: Duration = Duration::from_secs(7 * 24 * 3600);

/// What a session made, as callguard saw it. Paths are absolute and
/// slash-normalized; a branch is `(repository root, name)`; `repos` says which
/// repository a created path belongs to, so a branch pushed from a worktree
/// that is gone still resolves to its repository.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Owned {
    pub paths: Vec<String>,
    pub branches: Vec<(String, String)>,
    pub repos: Vec<(String, String)>,
}

/// One thing a call made; a line of the session file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "k", rename_all = "lowercase")]
pub enum Entry {
    Path { p: String },
    Branch { repo: String, b: String },
    Repo { p: String, repo: String },
}

impl Owned {
    pub fn add(&mut self, e: &Entry) {
        match e {
            Entry::Path { p } if !self.paths.contains(p) => self.paths.push(p.clone()),
            Entry::Branch { repo, b } => {
                let x = (repo.clone(), b.clone());
                if !self.branches.contains(&x) {
                    self.branches.push(x);
                }
            }
            Entry::Repo { p, repo } => {
                let x = (p.clone(), repo.clone());
                if !self.repos.contains(&x) {
                    self.repos.push(x);
                }
            }
            Entry::Path { .. } => {}
        }
    }

    pub fn is_empty(&self) -> bool {
        self.paths.is_empty() && self.branches.is_empty() && self.repos.is_empty()
    }
}

// --- Scratch directories -------------------------------------------------------

static SCRATCH: LazyLock<Regex> =
    LazyLock::new(|| builtin_regex(r"(?:^|/)temp/claude/[0-9a-f]+/([^/\s'\x22`;&|)]+)(?:/|$)"));

/// The session id in the Claude scratch directory a path or text names
/// (`.../Temp/claude/<hex>/<session id>/...`), lower case, for every such
/// mention in `text`. Backslashes count as slashes; `..` must be cleaned first.
pub(crate) fn scratch_sessions(text: &str) -> Vec<String> {
    let t = text.replace('\\', "/").to_ascii_lowercase();
    SCRATCH.captures_iter(&t).map(|c| c[1].to_owned()).collect()
}

/// Whether `p` (a cleaned path) is inside the scratch directory of `session`.
fn in_own_scratch(p: &str, session: &str) -> bool {
    !session.is_empty()
        && scratch_sessions(p)
            .iter()
            .any(|s| s.eq_ignore_ascii_case(session))
}

/// Whether `text` names a path in the Claude scratch directory of another
/// session than `session` ("" never matches: nothing is foreign to nobody).
pub(crate) fn names_foreign_scratch(text: &str, session: &str) -> bool {
    !session.is_empty()
        && scratch_sessions(text)
            .iter()
            .any(|s| !s.eq_ignore_ascii_case(session))
}

// --- Repositories --------------------------------------------------------------

/// The repository a directory belongs to: where `.git` is, a linked worktree
/// resolved to the repository it hangs from; else the repository a created
/// path was linked to; else the directory itself.
fn repo_root(env: &Env, dir: &str, owned: Option<&Owned>, local: &Local) -> String {
    // A directory only a variable names (`@var/..`) has no place on disk.
    let mut cur = (!dir.starts_with("@var/")).then(|| Path::new(dir));
    while let Some(d) = cur.filter(|d| !d.as_os_str().is_empty()) {
        let git = d.join(".git");
        if git.is_dir() {
            return env.normalize(&d.to_string_lossy(), "");
        }
        if git.is_file() {
            let head = read_head(&git);
            let gitdir = head
                .strip_prefix("gitdir:")
                .map(|g| g.trim().replace('\\', "/"));
            if let Some(g) = gitdir
                && let Some(i) = g.find("/.git/worktrees/")
            {
                return env.normalize(&g[..i], "");
            }
            return env.normalize(&d.to_string_lossy(), "");
        }
        cur = d.parent();
    }
    let linked = owned
        .into_iter()
        .flat_map(|o| &o.repos)
        .chain(&local.repos)
        .filter(|(p, _)| env.in_dir(dir, p))
        .max_by_key(|(p, _)| p.len());
    linked.map_or_else(|| dir.to_owned(), |(_, r)| r.clone())
}

fn read_head(p: &Path) -> String {
    let mut s = String::new();
    if let Ok(f) = fs::File::open(p) {
        let _ = f.take(1024).read_to_string(&mut s);
    }
    s.lines().next().unwrap_or_default().to_owned()
}

/// Whether something is at `p`: a file, or a directory with entries.
fn occupied(p: &str) -> bool {
    let path = Path::new(p);
    match fs::read_dir(path) {
        Ok(mut d) => d.next().is_some(),
        Err(_) => path.exists(),
    }
}

// --- Analysis of one command -----------------------------------------------------

/// What one command made and did, as far as the small parser can tell.
#[derive(Debug, Default)]
pub(crate) struct Analysis {
    pub worktree: Family,
    pub discard: Family,
    pub force_push: Family,
    /// `rm` targets that are a variable or a path this command made earlier
    /// (the words as written, quotes removed). A literal critical target
    /// (`/`, the home, the working directory) is never exempt: `rm-critical`
    /// still checks the path itself.
    pub exempt: Vec<String>,
    /// What the command makes that outlives it (for [`record`]).
    pub created: Vec<Entry>,
}

/// The git operations of one kind in a command.
#[derive(Debug, Default)]
pub(crate) struct Family {
    /// Times the kind's pattern matches the whole text.
    text: usize,
    /// Times it matches a command the parser found.
    found: usize,
    /// Of those, the ones that touch only owned things.
    owned: usize,
    example: String,
}

impl Family {
    /// What was owned (for the warning), when every operation of the kind is:
    /// the text holds exactly the operations the parser found, and each is
    /// owned. A heredoc body, a `bash -c` string or anything else the parser
    /// does not read makes `text` larger and the answer None.
    pub fn waived(&self) -> Option<&str> {
        (self.owned > 0 && self.owned == self.found && self.found == self.text)
            .then_some(self.example.as_str())
    }
}

static WORKTREE_REMOVE: LazyLock<Regex> =
    LazyLock::new(|| builtin_regex(r"\bgit\b[^;&|\n]*\bworktree\s+remove\b"));
static DISCARD: LazyLock<Regex> = LazyLock::new(|| builtin_regex(GIT_DISCARD_RE));
static FORCE_PUSH: LazyLock<Regex> = LazyLock::new(|| builtin_regex(GIT_FORCE_PUSH_RE));

#[derive(Debug, Default, Clone)]
struct Local {
    vars: Vec<String>,
    paths: Vec<String>,
    branches: Vec<(String, String)>,
    repos: Vec<(String, String)>,
}

/// Reads `command` as run from `cwd`. `owned` is what the session made; the
/// own scratch directory counts without it.
pub(crate) fn analyze(
    env: &Env,
    command: &str,
    cwd: &str,
    session_id: &str,
    owned: Option<&Owned>,
) -> Analysis {
    let mut w = Walker {
        env,
        session: session_id,
        owned,
        local: Local::default(),
        an: Analysis::default(),
        blocked: Vec::new(),
        remote: false,
    };
    w.an.worktree.text = WORKTREE_REMOVE.find_iter(command).count();
    w.an.discard.text = DISCARD.find_iter(command).count();
    w.an.force_push.text = FORCE_PUSH.find_iter(command).count();
    let start = (!cwd.is_empty()).then(|| env.normalize(cwd, ""));
    w.walk(command, start);
    let blocked = std::mem::take(&mut w.blocked);
    w.an.exempt.retain(|e| !blocked.contains(e));
    w.an
}

struct Walker<'a> {
    env: &'a Env,
    session: &'a str,
    owned: Option<&'a Owned>,
    local: Local,
    an: Analysis,
    /// Variable targets that a top-level `rm` uses without owning them: such a
    /// word is not exempt anywhere, `ssh h '...'` strings included.
    blocked: Vec<String>,
    /// Reading a remote command string: only its own `rm` targets matter.
    remote: bool,
}

const GIT_VALUED_GLOBALS: [&str; 5] = [
    "-c",
    "--exec-path",
    "--namespace",
    "--super-prefix",
    "--config-env",
];

impl Walker<'_> {
    fn walk(&mut self, command: &str, start: Option<String>) {
        let toks = shell_text::lex(command, true);
        let mut cwd = start;
        let mut stack: Vec<Option<String>> = Vec::new();
        let mut stage = Stage::default();
        let mut piped_before = false;
        let mut i = 0;
        while i < toks.len() {
            match &toks[i] {
                Tok::Word(w) => stage.words.push(w.clone()),
                Tok::Redir(op) => {
                    let target = match toks.get(i + 1) {
                        Some(Tok::Word(w)) => {
                            i += 1;
                            Some(w.clone())
                        }
                        _ => None,
                    };
                    stage.redirs.push((op.clone(), target));
                }
                Tok::Heredoc(_) => {}
                Tok::Open => {
                    self.stage(&std::mem::take(&mut stage), &mut cwd, piped_before, false);
                    stack.push(cwd.clone());
                }
                Tok::Close => {
                    self.stage(&std::mem::take(&mut stage), &mut cwd, piped_before, false);
                    cwd = stack.pop().unwrap_or(None);
                }
                Tok::Pipe => {
                    self.stage(&std::mem::take(&mut stage), &mut cwd, piped_before, true);
                    piped_before = true;
                }
                Tok::Seq => {
                    self.stage(&std::mem::take(&mut stage), &mut cwd, piped_before, false);
                    piped_before = false;
                }
            }
            i += 1;
        }
        self.stage(&stage, &mut cwd, piped_before, false);
    }

    /// A normalized absolute path for `p` as run from `cwd`; a variable this
    /// command made stands as `@var/NAME/rest`. None if it cannot be told.
    fn norm(&self, p: &str, cwd: Option<&str>) -> Option<String> {
        if let Some(rest) = p.strip_prefix('$') {
            let (name, tail) = var_split(rest)?;
            if !self.local.vars.iter().any(|v| v == name) || tail.contains("..") {
                return None;
            }
            return Some(format!("@var/{name}{tail}"));
        }
        if p.is_empty() || p.contains(['$', '`', '*', '?', '[', '{', '(']) {
            return None;
        }
        let mut p = self.env.slash(p);
        if self.env.windows {
            // git-bash writes drive `c` as `/c/...`.
            let b = p.as_bytes();
            if b.len() >= 2
                && b[0] == b'/'
                && b[1].is_ascii_alphabetic()
                && (b.len() == 2 || b[2] == b'/')
            {
                p = format!("{}:{}", b[1] as char, &p[2..]);
                if p.len() == 2 {
                    p.push('/');
                }
            }
        }
        if let Some(c) = cwd.filter(|c| c.starts_with("@var/")) {
            if self.env.is_abs(&p) || p.starts_with('~') || p.contains("..") {
                return (self.env.is_abs(&p)).then(|| self.env.normalize(&p, ""));
            }
            return Some(format!(
                "{}/{}",
                c.trim_end_matches('/'),
                p.trim_start_matches("./")
            ));
        }
        let n = self.env.normalize(&p, cwd.unwrap_or(""));
        self.env.is_abs(&n).then_some(n)
    }

    fn is_owned(&self, p: &str) -> bool {
        if p.starts_with("@var/") {
            return true;
        }
        if in_own_scratch(p, self.session) {
            return true;
        }
        let env = self.env;
        self.owned
            .into_iter()
            .flat_map(|o| &o.paths)
            .chain(&self.local.paths)
            .any(|q| env.in_dir(p, q))
    }

    fn is_owned_branch(&self, repo: &str, b: &str) -> bool {
        let env = self.env;
        self.owned
            .into_iter()
            .flat_map(|o| &o.branches)
            .chain(&self.local.branches)
            .any(|(r, n)| n == b && env.fold(r) == env.fold(repo))
    }

    fn make_path(&mut self, p: &str, durable: bool) {
        if self.env.is_broad_dir(p, None) {
            return;
        }
        if !self.local.paths.iter().any(|q| q == p) {
            self.local.paths.push(p.to_owned());
        }
        if durable {
            self.an.created.push(Entry::Path { p: p.to_owned() });
        }
    }

    fn make_branch(&mut self, repo: &str, b: &str) {
        self.local.branches.push((repo.to_owned(), b.to_owned()));
        self.an.created.push(Entry::Branch {
            repo: repo.to_owned(),
            b: b.to_owned(),
        });
    }

    fn root_of(&self, dir: &str) -> String {
        repo_root(self.env, dir, self.owned, &self.local)
    }

    fn stage(&mut self, st: &Stage, cwd: &mut Option<String>, piped: bool, pipes_on: bool) {
        // `NAME=$(mktemp ...)`: the variable names something this command made.
        let mut words = &st.words[..];
        while let Some(w) = words.first().filter(|w| is_assignment(&w.text)) {
            self.assignment(&w.text);
            words = &words[1..];
        }
        // Output redirections make (or empty) the file.
        for (op, target) in &st.redirs {
            if op.contains('>')
                && !op.contains('&')
                && let Some(t) = target
                    .as_ref()
                    .and_then(|t| self.norm(&t.text, cwd.as_deref()))
                && !t.starts_with("/dev/")
            {
                self.make_path(&t, false);
            }
        }
        let Some((name, argw)) = shell_text::program(words) else {
            return;
        };
        let args: Vec<&str> = argw.iter().map(|a| a.text.as_str()).collect();
        match name.as_str() {
            "cd" | "chdir" | "pushd" | "set-location" | "sl" => {
                if !piped && !pipes_on {
                    *cwd = args
                        .iter()
                        .find(|a| !a.starts_with('-'))
                        .and_then(|a| self.norm(a, cwd.as_deref()));
                }
            }
            "popd" => *cwd = None,
            "export" | "local" | "declare" | "typeset" | "readonly" => {
                for a in args.iter().filter(|a| is_assignment(a)) {
                    self.assignment(a);
                }
            }
            "mkdir" => {
                for a in args.iter().filter(|a| !a.starts_with('-')) {
                    if let Some(p) = self.norm(a, cwd.as_deref())
                        && !occupied(&p)
                    {
                        self.make_path(&p, false);
                    }
                }
            }
            "tee" => {
                for a in args.iter().filter(|a| !a.starts_with('-')) {
                    if let Some(p) = self.norm(a, cwd.as_deref()) {
                        self.make_path(&p, false);
                    }
                }
            }
            "git" => self.git(&args, cwd.as_deref()),
            "ssh" | "autossh" => self.ssh(argw),
            _ => {}
        }
        self.rm(words, cwd.as_deref());
    }

    fn assignment(&mut self, word: &str) {
        let Some((name, value)) = word.split_once('=') else {
            return;
        };
        let v = value.trim_start_matches(['$', '(', '`']).trim_start();
        let is_subst = value.starts_with("$(") || value.starts_with('`');
        if is_subst
            && v.strip_prefix("mktemp")
                .is_some_and(|r| r.is_empty() || r.starts_with([' ', ')', '`']))
            && !self.local.vars.iter().any(|x| x == name)
        {
            self.local.vars.push(name.to_owned());
        }
    }

    /// `rm` targets that are an owned variable or an owned path.
    fn rm(&mut self, words: &[Word], cwd: Option<&str>) {
        let toks: Vec<&str> = words.iter().map(|w| w.text.as_str()).collect();
        let Some(r) = removal(&toks) else { return };
        for t in r.targets {
            let var = t
                .strip_prefix('$')
                .and_then(var_split)
                .map(|(n, _)| n.to_owned());
            if let Some(name) = var {
                if self.local.vars.contains(&name) {
                    self.an.exempt.push(t.to_owned());
                } else if !self.remote {
                    self.blocked.push(t.to_owned());
                }
            } else if !self.remote
                && let Some(p) = self.norm(t.trim_end_matches("/*").trim_end_matches('/'), cwd)
                && self.is_owned(&p)
            {
                self.an.exempt.push(t.to_owned());
            }
        }
    }

    /// `ssh host '<one single-quoted command>'`: read as a command of its own,
    /// where nothing local is owned.
    fn ssh(&mut self, argw: &[Word]) {
        if self.remote {
            return;
        }
        // Options that take a value, then the host, then the command.
        const VALUED: [&str; 14] = [
            "-i", "-p", "-o", "-l", "-F", "-J", "-L", "-R", "-D", "-E", "-b", "-c", "-e", "-m",
        ];
        let mut i = 0;
        while i < argw.len() && argw[i].text.starts_with('-') {
            i += if VALUED.contains(&argw[i].text.as_str()) {
                2
            } else {
                1
            };
        }
        // argw[i] is the host.
        if let Some([w]) = argw.get(i + 1..)
            && w.single
        {
            let mut inner = Walker {
                env: self.env,
                session: "",
                owned: None,
                local: Local::default(),
                an: Analysis::default(),
                blocked: Vec::new(),
                remote: true,
            };
            inner.walk(&w.text, None);
            self.an.exempt.append(&mut inner.an.exempt);
        }
    }

    fn git(&mut self, args: &[&str], cwd: Option<&str>) {
        let mut cwd: Option<String> = cwd.map(str::to_owned);
        let mut i = 0;
        // Global options: `-C dir` moves, other directory options hide it.
        while i < args.len() && args[i].starts_with('-') {
            match args[i] {
                "-C" => {
                    cwd = args.get(i + 1).and_then(|d| self.norm(d, cwd.as_deref()));
                    i += 2;
                }
                a if GIT_VALUED_GLOBALS.contains(&a) => i += 2,
                "--git-dir" | "--work-tree" => {
                    cwd = None;
                    i += 2;
                }
                a if a.starts_with("--git-dir=") || a.starts_with("--work-tree=") => {
                    cwd = None;
                    i += 1;
                }
                _ => i += 1,
            }
        }
        let Some(&sub) = args.get(i) else { return };
        let rest = &args[i + 1..];
        let cwd = cwd.as_deref();
        match sub {
            "worktree" => match rest.first().copied() {
                Some("add") => self.worktree_add(&rest[1..], cwd),
                Some("remove") => self.worktree_remove(&rest[1..], cwd),
                _ => {}
            },
            "clone" => self.clone_repo(rest, cwd),
            "checkout" => self.checkout(rest, cwd),
            "switch" => self.switch(rest, cwd),
            "branch" => self.branch(rest, cwd),
            "reset" if rest.contains(&"--hard") => self.discard(cwd, &[]),
            "clean" => {
                let force = rest.iter().any(|a| {
                    *a == "--force"
                        || (a.starts_with('-') && !a.starts_with("--") && a[1..].contains('f'))
                });
                if force {
                    let paths: Vec<&str> = rest
                        .iter()
                        .copied()
                        .filter(|a| !a.starts_with('-'))
                        .collect();
                    self.discard(cwd, &paths);
                }
            }
            "push" => self.push(rest, cwd),
            _ => {}
        }
    }

    fn worktree_add(&mut self, args: &[&str], cwd: Option<&str>) {
        let mut branch: Option<&str> = None;
        let mut force = false;
        let mut positional: Vec<&str> = Vec::new();
        let mut i = 0;
        while i < args.len() {
            match args[i] {
                "-b" | "-B" | "--orphan" => {
                    branch = args.get(i + 1).copied();
                    force = args[i] == "-B";
                    i += 2;
                }
                "--reason" => i += 2,
                a if a.starts_with('-') => i += 1,
                a => {
                    positional.push(a);
                    i += 1;
                }
            }
        }
        let (Some(dir), Some(path)) = (cwd, positional.first()) else {
            return;
        };
        let Some(p) = self.norm(path, Some(dir)) else {
            return;
        };
        if p.starts_with("@var/") || occupied(&p) {
            return;
        }
        let repo = self.root_of(dir);
        self.make_path(&p, true);
        self.local.repos.push((p.clone(), repo.clone()));
        self.an.created.push(Entry::Repo {
            p,
            repo: repo.clone(),
        });
        if let Some(b) = branch {
            let start = positional.get(1).copied();
            self.create_branch(b, force, start, Some(dir));
        }
    }

    fn worktree_remove(&mut self, args: &[&str], cwd: Option<&str>) {
        self.an.worktree.found += 1;
        let targets: Vec<&str> = args
            .iter()
            .copied()
            .filter(|a| !a.starts_with('-'))
            .collect();
        if targets.is_empty() {
            return;
        }
        let mut example = String::new();
        for t in &targets {
            match self.norm(t, cwd) {
                Some(p) if self.is_owned(&p) => {
                    if example.is_empty() {
                        example = (*t).to_owned();
                    }
                }
                _ => return,
            }
        }
        self.an.worktree.owned += 1;
        if self.an.worktree.example.is_empty() {
            self.an.worktree.example = example;
        }
    }

    fn clone_repo(&mut self, args: &[&str], cwd: Option<&str>) {
        const VALUED: [&str; 13] = [
            "-b",
            "--branch",
            "--depth",
            "-o",
            "--origin",
            "-c",
            "--config",
            "--reference",
            "--separate-git-dir",
            "--template",
            "-j",
            "--jobs",
            "--filter",
        ];
        let mut positional: Vec<&str> = Vec::new();
        let mut i = 0;
        while i < args.len() {
            if VALUED.contains(&args[i]) {
                i += 2;
            } else if args[i].starts_with('-') {
                i += 1;
            } else {
                positional.push(args[i]);
                i += 1;
            }
        }
        let Some(url) = positional.first() else {
            return;
        };
        let dir = positional.get(1).map_or_else(
            || {
                url.trim_end_matches('/')
                    .rsplit(['/', ':', '\\'])
                    .next()
                    .unwrap_or_default()
                    .trim_end_matches(".git")
                    .to_owned()
            },
            |d| (*d).to_owned(),
        );
        if let Some(p) = self.norm(&dir, cwd)
            && !p.starts_with("@var/")
            && !occupied(&p)
        {
            self.make_path(&p, true);
        }
    }

    fn create_branch(&mut self, b: &str, force: bool, start: Option<&str>, cwd: Option<&str>) {
        let Some(dir) = cwd else { return };
        // A name only the shell knows (`"$b"` in a loop over someone's
        // branches) proves nothing about what it names.
        if b.is_empty() || b.starts_with('-') || b.contains(['$', '`', '*', '?', '[', '{', '(']) {
            return;
        }
        // `-B`/`-C` reset a branch that may exist (here or on the remote):
        // never a proof of creation. Nor is a branch started from the remote
        // branch of the same name: that checks out someone's existing work.
        if force || start.is_some_and(|s| s.rsplit('/').next() == Some(b) && s.contains('/')) {
            return;
        }
        // `-b` of a branch that exists fails in git, so it creates nothing.
        let repo = self.root_of(dir);
        self.make_branch(&repo, b);
    }

    fn checkout(&mut self, args: &[&str], cwd: Option<&str>) {
        if let Some(i) = args.iter().position(|a| *a == "-b" || *a == "-B") {
            if let Some(b) = args.get(i + 1) {
                let start = args.get(i + 2).copied().filter(|s| !s.starts_with('-'));
                self.create_branch(b, args[i] == "-B", start, cwd);
            }
            return;
        }
        // `checkout -- .` and `checkout .` discard the changes of the directory.
        if args.contains(&".") {
            self.discard(cwd, &[]);
        }
    }

    fn switch(&mut self, args: &[&str], cwd: Option<&str>) {
        if let Some(i) = args.iter().position(|a| *a == "-c" || *a == "-C")
            && let Some(b) = args.get(i + 1)
        {
            let start = args.get(i + 2).copied().filter(|s| !s.starts_with('-'));
            self.create_branch(b, args[i] == "-C", start, cwd);
        }
    }

    fn branch(&mut self, args: &[&str], cwd: Option<&str>) {
        const NOT_CREATE: [&str; 24] = [
            "-d",
            "-D",
            "--delete",
            "-m",
            "-M",
            "--move",
            "-f",
            "--force",
            "-c",
            "-C",
            "--copy",
            "-l",
            "--list",
            "-a",
            "-r",
            "-u",
            "--set-upstream-to",
            "--unset-upstream",
            "--edit-description",
            "--show-current",
            "--contains",
            "--merged",
            "--no-merged",
            "--points-at",
        ];
        if args.iter().any(|a| NOT_CREATE.contains(a)) {
            return;
        }
        let mut names = args.iter().filter(|a| !a.starts_with('-'));
        if let Some(b) = names.next() {
            self.create_branch(b, false, names.next().copied(), cwd);
        }
    }

    /// `reset --hard`, `clean -f`, `checkout .`: the working directory must be
    /// inside an owned path, and every pathspec must stay below it.
    fn discard(&mut self, cwd: Option<&str>, pathspecs: &[&str]) {
        self.an.discard.found += 1;
        let Some(dir) = cwd else { return };
        let escapes = |p: &&str| {
            p.starts_with(['/', '\\', '~', '$'])
                || p.contains("..")
                || p.as_bytes().get(1) == Some(&b':')
        };
        if !self.is_owned(dir) || pathspecs.iter().any(escapes) {
            return;
        }
        self.an.discard.owned += 1;
        if self.an.discard.example.is_empty() {
            self.an.discard.example = dir.to_owned();
        }
    }

    fn push(&mut self, args: &[&str], cwd: Option<&str>) {
        // Only a force push is of the family (the pattern's own test).
        let force = args.iter().any(|a| {
            a.starts_with("--force")
                || (a.starts_with('-') && !a.starts_with("--") && a[1..].contains('f'))
                || a.starts_with('+')
        });
        if !force {
            return;
        }
        self.an.force_push.found += 1;
        let mut positional: Vec<&str> = Vec::new();
        let mut i = 0;
        while i < args.len() {
            match args[i] {
                "-o" | "--push-option" | "--repo" | "--receive-pack" | "--exec" => i += 2,
                "--all" | "--mirror" | "--tags" | "--prune" | "--delete" | "-d"
                | "--follow-tags" => {
                    return;
                }
                a if a.starts_with('-') => i += 1,
                a => {
                    positional.push(a);
                    i += 1;
                }
            }
        }
        // remote, then one or more refspecs: none named is an implicit push.
        let refs = positional.get(1..).unwrap_or_default();
        let Some(dir) = cwd else { return };
        if refs.is_empty() {
            return;
        }
        let repo = self.root_of(dir);
        let mut example = String::new();
        for r in refs {
            let spec = r.trim_start_matches('+');
            let dst = match spec.split_once(':') {
                Some((src, dst)) if !src.is_empty() => dst,
                Some(_) => return, // `:branch` deletes
                None => spec,
            };
            let name = dst.strip_prefix("refs/heads/").unwrap_or(dst);
            if name.is_empty() || name == "HEAD" || name.contains(['*', '^', '~']) {
                return;
            }
            if !self.is_owned_branch(&repo, name) {
                return;
            }
            if example.is_empty() {
                example = format!("branch {name}");
            }
        }
        self.an.force_push.owned += 1;
        if self.an.force_push.example.is_empty() {
            self.an.force_push.example = example;
        }
    }
}

fn is_assignment(w: &str) -> bool {
    w.split_once('=').is_some_and(|(n, _)| {
        !n.is_empty()
            && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            && !n.starts_with(|c: char| c.is_ascii_digit())
    })
}

/// `NAME` and what follows for the text after a `$`: `NAME`, `NAME/x`,
/// `{NAME}/x`. None for anything else (`$(`, `$1`).
fn var_split(rest: &str) -> Option<(&str, &str)> {
    let (name, tail) = if let Some(r) = rest.strip_prefix('{') {
        r.split_once('}')?
    } else {
        let end = rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(rest.len());
        rest.split_at(end)
    };
    let ok = !name.is_empty()
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    (ok && (tail.is_empty() || tail.starts_with('/'))).then_some((name, tail))
}

// --- Recording ---------------------------------------------------------------------

/// What `req` makes that a later call of the session may own. Only the
/// request's own words: the shell command or the Write tool's path.
pub fn record(req: &Request) -> Vec<Entry> {
    let env = Env::host();
    let input: Value = req
        .tool
        .input
        .as_deref()
        .and_then(|r| serde_json::from_str(r.get()).ok())
        .unwrap_or(Value::Null);
    let text = |k: &str| input.get(k).and_then(Value::as_str).unwrap_or_default();
    match kind_of(&req.tool.name) {
        KIND_SHELL => {
            let command = text("command");
            if !command.contains("git") {
                return Vec::new();
            }
            analyze(&env, command, &req.cwd, &req.session_id, None).created
        }
        KIND_WRITE if req.tool.name == "Write" => {
            let p = text("file_path");
            if p.is_empty() {
                return Vec::new();
            }
            let n = env.normalize(p, &req.cwd);
            if env.is_abs(&n) && !env.is_broad_dir(&n, None) {
                vec![Entry::Path { p: n }]
            } else {
                Vec::new()
            }
        }
        _ => Vec::new(),
    }
}

// --- The session file --------------------------------------------------------------

/// The directory of the per-session files, beside `instructions/`; None if the
/// state directory cannot be told (no home).
pub fn default_dir() -> Option<PathBuf> {
    let log = crate::declog::default_path()?;
    Path::new(&log).parent().map(|p| p.join(DIR_NAME))
}

fn session_file(dir: &Path, session_id: &str) -> Option<PathBuf> {
    crate::instructions::session_file_name(session_id).map(|n| dir.join(format!("{n}.jsonl")))
}

/// What the session file holds; empty if there is none or it cannot be read.
/// A torn or foreign line is skipped.
pub fn load(dir: &Path, session_id: &str) -> Owned {
    let mut out = Owned::default();
    let Some(file) = session_file(dir, session_id) else {
        return out;
    };
    let mut text = String::new();
    let Ok(f) = fs::File::open(&file) else {
        return out;
    };
    if !f.metadata().is_ok_and(|m| m.is_file()) {
        return out;
    }
    let _ = f.take(MAX_STATE_BYTES).read_to_string(&mut text);
    for line in text.lines() {
        if let Ok(e) = serde_json::from_str::<Entry>(line) {
            out.add(&e);
        }
    }
    out
}

/// Appends the entries not yet in the session file (one write), and deletes
/// session files older than 7 days.
pub fn append(dir: &Path, session_id: &str, entries: &[Entry]) -> io::Result<()> {
    let Some(file) = session_file(dir, session_id) else {
        return Ok(());
    };
    if entries.is_empty() {
        return Ok(());
    }
    fs::create_dir_all(dir)?;
    prune(dir);
    let known = load(dir, session_id);
    if fs::metadata(&file).is_ok_and(|m| m.len() >= MAX_STATE_BYTES) {
        return Ok(());
    }
    let mut seen = known;
    let mut text = String::new();
    for e in entries {
        let before = seen.clone();
        seen.add(e);
        if seen != before
            && let Ok(line) = serde_json::to_string(e)
        {
            text.push_str(&line);
            text.push('\n');
        }
    }
    if text.is_empty() {
        return Ok(());
    }
    fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&file)?
        .write_all(text.as_bytes())
}

fn prune(dir: &Path) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    let now = SystemTime::now();
    for e in rd.flatten() {
        let p = e.path();
        let old = p.extension().is_some_and(|x| x == "jsonl")
            && e.metadata()
                .and_then(|m| m.modified())
                .is_ok_and(|t| now.duration_since(t).is_ok_and(|age| age > MAX_AGE));
        if old {
            let _ = fs::remove_file(&p);
        }
    }
}

#[cfg(test)]
mod tests;
