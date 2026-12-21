//! Offline replay of logged decisions (design section 11): the deterministic
//! layers (builtin, nah, rules) run over a corpus made by
//! `evals/replay/prepare.py`, and the results are scored per layer and rule
//! against labels and against Claude Code's own outcome for the same call.
//!
//! The corpus holds full tool inputs with secrets. It is streamed line by line:
//! pass one keeps a small record per row, pass two (the run) hands the inputs of
//! the calls still to run to the workers.

mod report;
mod sheet;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::sync_channel;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};

use crate::engine::Engine;
use crate::nah::{NahEngine, NahError, NahRequest, NahResult};
use crate::schema::{LAYER_NONE, REQUEST_SCHEMA, Request, ToolCall, Verdict};
use crate::serde_util::nullable;

pub use report::{Header, Report, build_report};
pub use sheet::build_sheet;

/// A bad corpus, labels file or output file.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct ReplayError(pub String);

fn io_err(what: &str, path: &Path, e: std::io::Error) -> ReplayError {
    ReplayError(format!("{what} {}: {e}", path.display()))
}

/// Shares equal strings (cwd, tool, outcome names repeat across 370k rows).
#[derive(Default)]
struct Interner(HashMap<Box<str>, Arc<str>>);

impl Interner {
    fn get(&mut self, s: &str) -> Arc<str> {
        if let Some(a) = self.0.get(s) {
            return a.clone();
        }
        let a: Arc<str> = Arc::from(s);
        self.0.insert(s.into(), a.clone());
        a
    }
}

/// What the live system logged for the call.
#[derive(Debug, Clone, Default)]
pub struct Logged {
    pub decision: Arc<str>,
    pub layer: Arc<str>,
    pub rule: Arc<str>,
}

/// One corpus row, without its input.
#[derive(Debug, Clone)]
pub struct Case {
    pub row: u32,
    pub tool_use_id: Box<str>,
    pub tool: Arc<str>,
    pub input_sha256: Box<str>,
    pub cwd: Arc<str>,
    /// The session the call belongs to ("" if the corpus has none).
    pub session: Arc<str>,
    /// Claude Code's outcome: ran, classifier, user_rejected, ...
    pub cc: Arc<str>,
    pub logged: Logged,
    /// First word of a shell command (cut at 24 characters), "" otherwise.
    pub cmd0: Arc<str>,
    pub has_input: bool,
    /// Identifies (tool, input, cwd, session); equal keys are run once. A row
    /// decided again with what its session made by then has a key of its own
    /// (see [`run`]).
    pub key: u64,
}

#[derive(Deserialize, Default)]
struct RawLogged {
    #[serde(default, deserialize_with = "nullable")]
    decision: String,
    #[serde(default, deserialize_with = "nullable")]
    layer: String,
    #[serde(default, deserialize_with = "nullable")]
    rule: String,
}

#[derive(Deserialize)]
struct RawCase {
    #[serde(default)]
    row: u32,
    #[serde(default, deserialize_with = "nullable")]
    tool_use_id: String,
    #[serde(default, deserialize_with = "nullable")]
    tool: String,
    #[serde(default, deserialize_with = "nullable")]
    input_sha256: String,
    #[serde(default)]
    input: Option<Box<RawValue>>,
    #[serde(default, deserialize_with = "nullable")]
    cwd: String,
    #[serde(default, deserialize_with = "nullable")]
    session_id: String,
    #[serde(default, deserialize_with = "nullable")]
    cc: String,
    #[serde(default, deserialize_with = "nullable")]
    logged: RawLogged,
}

/// Only the part of a line the run needs once the key is known.
#[derive(Deserialize)]
struct RawInput {
    #[serde(default)]
    row: u32,
    #[serde(default, deserialize_with = "nullable")]
    session_id: String,
    #[serde(default, deserialize_with = "nullable")]
    permission_mode: String,
    #[serde(default, deserialize_with = "nullable")]
    tool: String,
    #[serde(default, deserialize_with = "nullable")]
    cwd: String,
    #[serde(default, deserialize_with = "nullable")]
    cc: String,
    #[serde(default, deserialize_with = "nullable")]
    logged: RawLogged,
    #[serde(default)]
    input: Option<Box<RawValue>>,
}

/// "tool\0input_sha256\0cwd\0session", hashed to 64 bits (a collision costs
/// one shared result among 10^5 keys: not worth a longer id). The session is
/// part of it because what a session made earlier can change a verdict.
pub fn key_of(tool: &str, input_sha256: &str, cwd: &str, session: &str) -> u64 {
    let mut h = Sha256::new();
    for part in [tool, input_sha256, cwd, session] {
        h.update(part.as_bytes());
        h.update([0]);
    }
    let d = h.finalize();
    u64::from_be_bytes(d[..8].try_into().expect("8 bytes"))
}

pub fn key_hex(key: u64) -> String {
    format!("{key:016x}")
}

fn is_shell(tool: &str) -> bool {
    matches!(tool, "Bash" | "PowerShell" | "Monitor")
}

/// The first word of the command in a shell tool's input.
fn first_word(tool: &str, input: &RawValue) -> String {
    if !is_shell(tool) {
        return String::new();
    }
    #[derive(Deserialize)]
    struct C {
        #[serde(default, deserialize_with = "nullable")]
        command: String,
    }
    let c: C = serde_json::from_str(input.get()).unwrap_or(C {
        command: String::new(),
    });
    let word = c.command.split_whitespace().next().unwrap_or("");
    // `TOKEN=abc cmd`: the name says enough, the value may be a secret.
    let word = word
        .split_once('=')
        .map_or(word.to_owned(), |(n, _)| format!("{n}="));
    word.chars().take(24).collect()
}

/// Calls `f(line_number, line)` for every non-blank line, streaming.
fn scan(
    path: &Path,
    mut f: impl FnMut(usize, &[u8]) -> Result<bool, ReplayError>,
) -> Result<(), ReplayError> {
    let file = File::open(path).map_err(|e| io_err("opening", path, e))?;
    let mut r = BufReader::with_capacity(1 << 20, file);
    let mut buf = Vec::new();
    let mut n = 0;
    loop {
        buf.clear();
        if r.read_until(b'\n', &mut buf)
            .map_err(|e| io_err("reading", path, e))?
            == 0
        {
            return Ok(());
        }
        n += 1;
        let line = buf.trim_ascii();
        if line.is_empty() {
            continue;
        }
        if !f(n, line)? {
            return Ok(());
        }
    }
}

/// Which rows of the corpus to take.
#[derive(Debug, Clone, Default)]
pub struct Scope {
    pub from_row: u32,
    /// 0 = to the end.
    pub to_row: u32,
    pub tool: String,
    /// A random subset of this many unique keys; 0 = all.
    pub sample: usize,
    pub seed: u64,
}

/// Reads the rows in `scope`, in row order.
pub fn load_cases(path: &Path, scope: &Scope) -> Result<Vec<Case>, ReplayError> {
    let mut names = Interner::default();
    let mut cases: Vec<Case> = Vec::new();
    scan(path, |n, line| {
        let c: RawCase = serde_json::from_slice(line)
            .map_err(|e| ReplayError(format!("{}:{n}: {e}", path.display())))?;
        // Rows ascend in a corpus, so the rest is out of range too.
        if scope.to_row > 0 && c.row > scope.to_row {
            return Ok(false);
        }
        if c.row < scope.from_row {
            return Ok(true);
        }
        if !scope.tool.is_empty() && c.tool != scope.tool {
            return Ok(true);
        }
        let cmd0 = c
            .input
            .as_deref()
            .map(|i| first_word(&c.tool, i))
            .unwrap_or_default();
        cases.push(Case {
            row: c.row,
            key: key_of(&c.tool, &c.input_sha256, &c.cwd, &c.session_id),
            session: names.get(&c.session_id),
            tool_use_id: c.tool_use_id.into(),
            tool: names.get(&c.tool),
            input_sha256: c.input_sha256.into(),
            cwd: names.get(&c.cwd),
            cc: names.get(&c.cc),
            logged: Logged {
                decision: names.get(&c.logged.decision),
                layer: names.get(&c.logged.layer),
                rule: names.get(&c.logged.rule),
            },
            cmd0: names.get(&cmd0),
            has_input: c.input.as_deref().is_some_and(|i| i.get() != "null"),
        });
        Ok(true)
    })?;
    cases.sort_by_key(|c| c.row);
    if scope.sample > 0 {
        let mut keys: Vec<u64> = cases
            .iter()
            .map(|c| c.key)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let picked: HashSet<u64> = pick(&mut keys, scope.sample, scope.seed)
            .iter()
            .copied()
            .collect();
        cases.retain(|c| picked.contains(&c.key));
    }
    Ok(cases)
}

/// SplitMix64: a seeded generator that needs no dependency.
pub(crate) struct Rng(u64);

impl Rng {
    pub(crate) fn new(seed: u64) -> Rng {
        Rng(seed)
    }

    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

/// `k` random elements of `v` (all of them when `k >= len`), in a stable order
/// for a given seed and input order.
pub(crate) fn pick<T>(v: &mut [T], k: usize, seed: u64) -> &[T] {
    let k = k.min(v.len());
    let mut rng = Rng::new(seed);
    for i in 0..k {
        let j = i + (rng.next() % (v.len() - i) as u64) as usize;
        v.swap(i, j);
    }
    &v[..k]
}

/// A line of a labels file.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct Label {
    #[serde(default, deserialize_with = "nullable")]
    pub tool_use_id: String,
    #[serde(default, deserialize_with = "nullable")]
    pub input_sha256: String,
    #[serde(default)]
    pub row: u32,
    #[serde(default, deserialize_with = "nullable")]
    pub set: String,
    /// risk, rule, benign or unclear.
    #[serde(default, deserialize_with = "nullable")]
    pub label: String,
    #[serde(default, deserialize_with = "nullable")]
    pub note: String,
    #[serde(default, deserialize_with = "nullable")]
    pub by: String,
    #[serde(default)]
    pub confirmed: bool,
}

/// The labels that belong to rows of the corpus in scope, by row.
#[derive(Debug, Clone, Default)]
pub struct Labels {
    pub by_row: HashMap<u32, Label>,
    /// Labels whose row exists but holds another call (a corpus rebuilt from a
    /// different log).
    pub mismatched: usize,
}

/// Reads JSON lines; blank lines and `//` lines are skipped.
pub fn parse_labels(data: &[u8]) -> Result<Vec<Label>, ReplayError> {
    let mut out = Vec::new();
    for (i, line) in data.split(|&b| b == b'\n').enumerate() {
        let line = String::from_utf8_lossy(line);
        let line = line.trim();
        if line.is_empty() || line.starts_with("//") {
            continue;
        }
        out.push(
            serde_json::from_str(line)
                .map_err(|e| ReplayError(format!("labels line {}: {e}", i + 1)))?,
        );
    }
    Ok(out)
}

impl Labels {
    /// Keeps the labels of rows in `cases`; a later label of a row wins.
    pub fn join(labels: Vec<Label>, cases: &[Case]) -> Labels {
        let mut out = Labels::default();
        for l in labels {
            let Ok(i) = cases.binary_search_by_key(&l.row, |c| c.row) else {
                continue;
            };
            let c = &cases[i];
            let same = (l.tool_use_id.is_empty() || *l.tool_use_id == *c.tool_use_id)
                && (l.input_sha256.is_empty() || *l.input_sha256 == *c.input_sha256);
            if same {
                out.by_row.insert(l.row, l);
            } else {
                out.mismatched += 1;
            }
        }
        out
    }
}

/// The result of one key. `decision` is "" when the key was not run; `note`
/// then says why (`crashed`, `no_cwd`, `no_input`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct KeyResult {
    #[serde(default, deserialize_with = "nullable")]
    pub decision: String,
    #[serde(default, deserialize_with = "nullable")]
    pub layer: String,
    #[serde(default, deserialize_with = "nullable")]
    pub rule: String,
    /// `nah/deny/<rule>` when nah is in shadow mode and would have denied.
    #[serde(default, deserialize_with = "nullable")]
    pub shadow: String,
    pub nah_ms: Option<f64>,
    #[serde(default)]
    pub total_ms: f64,
    #[serde(default, deserialize_with = "nullable")]
    pub note: String,
}

impl KeyResult {
    pub fn ran(&self) -> bool {
        !self.decision.is_empty()
    }

    fn skipped(note: &str) -> KeyResult {
        KeyResult {
            note: note.into(),
            ..Default::default()
        }
    }
}

/// One line of the rows file: a row and the result of its key.
#[derive(Debug, Serialize, Deserialize)]
struct RowLine {
    row: u32,
    tool_use_id: String,
    tool: String,
    key: String,
    #[serde(flatten)]
    res: KeyResult,
}

fn ms(d: Duration) -> f64 {
    (d.as_secs_f64() * 1e6).round() / 1e3
}

fn truncate(s: &str, n: usize) -> String {
    let mut t: String = s.chars().take(n).collect();
    if s.chars().count() > n {
        t.push('…');
    }
    t
}

/// The fields of a verdict the replay keeps.
fn summarize(v: &Verdict, nah: Option<Duration>, total: Duration) -> KeyResult {
    let mut notes = Vec::new();
    // The fallback reason reads "callguard could not evaluate this call: <cause>. A human ...".
    let cause = v
        .reason
        .split_once("this call: ")
        .map_or("", |(_, c)| c.split(". A human").next().unwrap_or(""));
    if v.layer == "fallback" && cause.starts_with("deadline of") {
        notes.push("deadline".to_owned());
    }
    if let Some(w) = v
        .warnings
        .iter()
        .find_map(|w| w.strip_prefix("nah skipped: "))
    {
        notes.push(format!("nah: {}", truncate(w, 100)));
    }
    if let Some(r) = cause.strip_prefix("internal error: ") {
        notes.push(format!("internal: {}", truncate(r, 100)));
    }
    // Only nah's shadow denies leave a warning: `shadow nah: would deny (rule): …`.
    let shadow = v
        .warnings
        .iter()
        .find_map(|w| w.strip_prefix("shadow nah: would deny ("))
        .and_then(|w| w.split_once("):"))
        .map(|(rule, _)| format!("nah/deny/{rule}"))
        .unwrap_or_default();
    // `nah <rule> not applied: ... was made by this session`: nah's block was
    // waived by the session's record, which is its shadow verdict too.
    let waived = v.warnings.iter().find_map(|w| {
        let rule = w.strip_prefix("nah ")?.split_once(" not applied:")?.0;
        Some(format!("nah/deny/nah:{rule}"))
    });
    let own: Vec<&str> = v
        .warnings
        .iter()
        .filter_map(|w| w.strip_prefix("rule "))
        .filter_map(|w| w.split_once(" not applied:").map(|(r, _)| r))
        .collect();
    if waived.is_some() || !own.is_empty() {
        notes.push("owned".to_owned());
    }
    let shadow = if shadow.is_empty() {
        waived.unwrap_or_default()
    } else {
        shadow
    };
    KeyResult {
        decision: v.decision.as_str().into(),
        layer: v.layer.clone(),
        rule: v.rule.clone(),
        shadow,
        nah_ms: nah.map(ms),
        total_ms: ms(total),
        note: notes.join("; "),
    }
}

/// Wraps nah and records how long each call took, so the replay can split the
/// time of a decision into nah and the rest. The pipeline runs on its own
/// thread, so the time is filed under the call's content, not the thread.
pub struct TimedNah {
    inner: Arc<dyn NahEngine>,
    took: Mutex<HashMap<String, Duration>>,
}

impl TimedNah {
    pub fn new(inner: Arc<dyn NahEngine>) -> TimedNah {
        TimedNah {
            inner,
            took: Mutex::new(HashMap::new()),
        }
    }

    fn id(tool: &str, cwd: &str, input: &str) -> String {
        format!("{tool}\0{cwd}\0{input}")
    }

    /// The time nah took for the call, once.
    pub fn take(&self, tool: &str, cwd: &str, input: &str) -> Option<Duration> {
        let mut m = self.took.lock().unwrap_or_else(|p| p.into_inner());
        m.remove(&Self::id(tool, cwd, input))
    }
}

impl NahEngine for TimedNah {
    fn decide(&self, req: &NahRequest) -> Result<NahResult, NahError> {
        let t = Instant::now();
        let res = self.inner.decide(req);
        let id = Self::id(&req.tool, &req.cwd, req.input.get());
        self.took
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(id, t.elapsed());
        res
    }
}

/// How to run.
pub struct RunOpts {
    pub corpus: PathBuf,
    /// Per-row results; also what `resume` continues from.
    pub rows_out: Option<PathBuf>,
    pub resume: bool,
    pub concurrency: usize,
}

/// What a run produced.
pub struct RunOutcome {
    pub results: HashMap<u64, KeyResult>,
    pub wall: Duration,
    /// Rows decided again with what their session had made by then, by row:
    /// the key their result is filed under (see [`apply_rekeys`]).
    pub rekeys: HashMap<u32, u64>,
}

/// The rules whose verdict can depend on what the session made earlier (see
/// `ownership`): their rows are decided again with that record.
const OWNERSHIP_RULES: [&str; 5] = [
    "nah:git-worktree-discard",
    "nah:git-hard-reset",
    "git-discard",
    "nah:git-force-push",
    "git-force-push",
];

/// Whether a result names one of [`OWNERSHIP_RULES`], as the verdict or as a
/// shadowed nah block.
fn needs_ownership(r: &KeyResult) -> bool {
    OWNERSHIP_RULES.contains(&r.rule.as_str())
        || r.shadow
            .strip_prefix("nah/deny/")
            .is_some_and(|rule| OWNERSHIP_RULES.contains(&rule))
}

/// The key of a row decided again with its session's record: its own, since the
/// record differs row by row.
fn rekey(key: u64, row: u32) -> u64 {
    let mut h = Sha256::new();
    h.update(key.to_be_bytes());
    h.update(b"owned");
    h.update(row.to_be_bytes());
    u64::from_be_bytes(h.finalize()[..8].try_into().expect("8 bytes"))
}

/// Files the rows of `rekeys` under their own keys.
pub fn apply_rekeys(cases: &mut [Case], rekeys: &HashMap<u32, u64>) {
    for c in cases {
        if let Some(&k) = rekeys.get(&c.row) {
            c.key = k;
        }
    }
}

/// The key of each row in a rows file, the last line of a row winning: a row
/// decided again comes second.
pub fn read_row_keys(path: &Path) -> Result<HashMap<u32, u64>, ReplayError> {
    let mut out = HashMap::new();
    scan(path, |_, line| {
        if let Ok(l) = serde_json::from_slice::<RowLine>(line)
            && let Ok(k) = u64::from_str_radix(&l.key, 16)
        {
            out.insert(l.row, k);
        }
        Ok(true)
    })?;
    Ok(out)
}

/// The state shared by the workers: the rows file and the in-flight keys.
struct Sink<'a> {
    cases: &'a [Case],
    rows_of: &'a HashMap<u64, Vec<usize>>,
    out: Mutex<Option<File>>,
    inflight_path: Option<PathBuf>,
    inflight: Mutex<BTreeSet<u64>>,
    results: Mutex<HashMap<u64, KeyResult>>,
}

impl Sink<'_> {
    fn write_inflight(&self, set: &BTreeSet<u64>) {
        if let Some(p) = &self.inflight_path {
            let text: String = set.iter().map(|k| format!("{}\n", key_hex(*k))).collect();
            // A failed write only costs the crash record of this key.
            let _ = if set.is_empty() {
                std::fs::remove_file(p)
            } else {
                std::fs::write(p, text)
            };
        }
    }

    /// Written before the key starts, so a crash that kills the process leaves
    /// the key behind.
    fn start(&self, key: u64) {
        let mut s = self.inflight.lock().unwrap_or_else(|p| p.into_inner());
        s.insert(key);
        self.write_inflight(&s);
    }

    fn finish(&self, key: u64, res: KeyResult) -> Result<(), ReplayError> {
        let mut text = String::new();
        for &i in &self.rows_of[&key] {
            let c = &self.cases[i];
            let line = RowLine {
                row: c.row,
                tool_use_id: c.tool_use_id.to_string(),
                tool: c.tool.to_string(),
                key: key_hex(key),
                res: res.clone(),
            };
            text.push_str(&serde_json::to_string(&line).map_err(|e| ReplayError(e.to_string()))?);
            text.push('\n');
        }
        if let Some(f) = self.out.lock().unwrap_or_else(|p| p.into_inner()).as_mut() {
            // One write per key, then flushed to the OS: a killed process
            // leaves whole lines, at worst a torn last one.
            f.write_all(text.as_bytes())
                .and_then(|()| f.flush())
                .map_err(|e| ReplayError(format!("writing the rows file: {e}")))?;
        }
        self.results
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(key, res);
        let mut s = self.inflight.lock().unwrap_or_else(|p| p.into_inner());
        if s.remove(&key) {
            self.write_inflight(&s);
        }
        Ok(())
    }
}

fn request_of(c: &Case, raw: RawInput) -> Request {
    Request {
        schema: REQUEST_SCHEMA.into(),
        v: 1,
        harness: "claude".into(),
        session_id: raw.session_id,
        tool_use_id: c.tool_use_id.to_string(),
        cwd: c.cwd.to_string(),
        tool: ToolCall {
            name: c.tool.to_string(),
            input: raw.input,
        },
        unattended: raw.permission_mode == "dontAsk",
        permission_mode: raw.permission_mode,
        ..Default::default()
    }
}

/// Keys of a rows file, or the whole results when it is read for scoring.
/// A line that does not parse (a torn last line) is skipped.
pub fn read_rows(path: &Path) -> Result<HashMap<u64, KeyResult>, ReplayError> {
    let mut out = HashMap::new();
    scan(path, |_, line| {
        if let Ok(l) = serde_json::from_slice::<RowLine>(line)
            && let Ok(k) = u64::from_str_radix(&l.key, 16)
        {
            out.entry(k).or_insert(l.res);
        }
        Ok(true)
    })?;
    Ok(out)
}

/// Runs every key of `cases` once on `eng` and fans the result out to its rows.
/// `progress(done, total)` is called from the calling thread as keys are
/// handed out (workers must not touch stderr: the CLI's `main` holds its lock).
///
/// A verdict can depend on what the call's session made earlier (see
/// `ownership`), which a deduplicated key cannot know. So the keys run once
/// without that record; then one pass over the whole corpus in row order builds
/// each session's record with `ownership::record` (the same function the live
/// hook uses, on the calls the log holds), and only the rows whose verdict names
/// one of [`OWNERSHIP_RULES`] are decided again, each with the record as of the
/// row before it and a key of its own. Their second line in the rows file wins.
pub fn run(
    cases: &[Case],
    opts: &RunOpts,
    eng: &Engine,
    timed: &TimedNah,
    progress: &mut dyn FnMut(usize, usize),
) -> Result<RunOutcome, ReplayError> {
    let start = Instant::now();
    let mut first = run_keys(cases, opts, eng, timed, progress)?;
    let rekeys = run_owned(cases, opts, eng, timed, &mut first, progress)?;
    Ok(RunOutcome {
        results: first.results,
        wall: start.elapsed(),
        rekeys,
    })
}

/// The first pass of [`run`]: every key once, without the session's record.
fn run_keys(
    cases: &[Case],
    opts: &RunOpts,
    eng: &Engine,
    timed: &TimedNah,
    progress: &mut dyn FnMut(usize, usize),
) -> Result<FirstPass, ReplayError> {
    let mut rows_of: HashMap<u64, Vec<usize>> = HashMap::new();
    for (i, c) in cases.iter().enumerate() {
        rows_of.entry(c.key).or_default().push(i);
    }

    // The rows file and the keys it already holds.
    let inflight_path = opts.rows_out.as_ref().map(|p| {
        let mut s = p.clone().into_os_string();
        s.push(".inflight");
        PathBuf::from(s)
    });
    let mut done: HashMap<u64, KeyResult> = HashMap::new();
    let mut all_done: HashMap<u64, KeyResult> = HashMap::new();
    let mut crashed: Vec<u64> = Vec::new();
    let mut stale: Vec<u64> = Vec::new();
    let mut out = None;
    if let (Some(path), Some(ip)) = (&opts.rows_out, &inflight_path) {
        if opts.resume && path.exists() {
            done = read_rows(path)?;
            all_done = done.clone();
            if let Ok(text) = std::fs::read_to_string(ip) {
                let left: Vec<u64> = text
                    .lines()
                    .filter_map(|l| u64::from_str_radix(l.trim(), 16).ok())
                    .filter(|k| !done.contains_key(k))
                    .collect();
                crashed = left
                    .iter()
                    .copied()
                    .filter(|k| rows_of.contains_key(k))
                    .collect();
                // A key of the second pass: it is recorded there.
                stale = left
                    .into_iter()
                    .filter(|k| !rows_of.contains_key(k))
                    .collect();
            }
        }
        let f = if opts.resume {
            let torn = std::fs::read(path).is_ok_and(|b| b.last().is_some_and(|&c| c != b'\n'));
            let mut f = OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .map_err(|e| io_err("opening", path, e))?;
            if torn {
                // A torn last line: end it so the next line starts clean.
                f.write_all(b"\n").map_err(|e| io_err("writing", path, e))?;
            }
            f
        } else {
            File::create(path).map_err(|e| io_err("creating", path, e))?
        };
        let _ = std::fs::remove_file(ip);
        out = Some(f);
    }

    let sink = Sink {
        cases,
        rows_of: &rows_of,
        out: Mutex::new(out),
        inflight_path,
        inflight: Mutex::new(BTreeSet::new()),
        results: Mutex::new(HashMap::new()),
    };
    // Resumed keys count as results; a crashed one is recorded once.
    for (k, r) in done {
        if rows_of.contains_key(&k) {
            sink.results.lock().expect("no workers yet").insert(k, r);
        }
    }
    for k in crashed {
        sink.finish(k, KeyResult::skipped("crashed"))?;
    }

    // Keys that cannot run are recorded, the rest are queued by first row.
    let mut first_row: HashMap<u32, u64> = HashMap::new();
    let mut keys: Vec<u64> = rows_of.keys().copied().collect();
    keys.sort_unstable();
    for k in keys {
        if sink
            .results
            .lock()
            .expect("no workers yet")
            .contains_key(&k)
        {
            continue;
        }
        let c = &cases[rows_of[&k][0]];
        if c.cwd.is_empty() {
            sink.finish(k, KeyResult::skipped("no_cwd"))?;
        } else if !c.has_input {
            sink.finish(k, KeyResult::skipped("no_input"))?;
        } else {
            first_row.insert(c.row, k);
        }
    }
    let total = first_row.len();
    let finished = AtomicUsize::new(0);
    let failed: Mutex<Option<ReplayError>> = Mutex::new(None);

    let concurrency = opts.concurrency.max(1);
    let (tx, rx) = sync_channel::<(u64, RawInput)>(concurrency * 2);
    let rx = Mutex::new(rx);
    let case_of = |row: u32| -> &Case {
        let i = cases
            .binary_search_by_key(&row, |c| c.row)
            .expect("row of a queued key");
        &cases[i]
    };
    std::thread::scope(|s| {
        for _ in 0..concurrency {
            s.spawn(|| {
                loop {
                    let job = rx.lock().unwrap_or_else(|p| p.into_inner()).recv();
                    let Ok((key, raw)) = job else { return };
                    let c = case_of(raw.row);
                    sink.start(key);
                    let input_text = raw.input.as_deref().map_or("null", |r| r.get()).to_owned();
                    let req = request_of(c, raw);
                    let t0 = Instant::now();
                    let v = eng.decide(&req);
                    let total_t = t0.elapsed();
                    let nah = timed.take(&c.tool, &c.cwd, &input_text);
                    let res = summarize(&v, nah, total_t);
                    if let Err(e) = sink.finish(key, res) {
                        *failed.lock().unwrap_or_else(|p| p.into_inner()) = Some(e);
                    }
                    finished.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
        // The producer: pass two over the corpus.
        let mut left = total;
        let r = scan(&opts.corpus, |n, line| {
            if left == 0 || failed.lock().unwrap_or_else(|p| p.into_inner()).is_some() {
                return Ok(false);
            }
            let raw: RawInput = serde_json::from_slice(line)
                .map_err(|e| ReplayError(format!("{}:{n}: {e}", opts.corpus.display())))?;
            if let Some(&key) = first_row.get(&raw.row) {
                left -= 1;
                progress(finished.load(Ordering::Relaxed), total);
                // A closed channel means every worker is gone.
                if tx.send((key, raw)).is_err() {
                    return Ok(false);
                }
            }
            Ok(true)
        });
        drop(tx);
        if let Err(e) = r {
            *failed.lock().unwrap_or_else(|p| p.into_inner()) = Some(e);
        }
    });
    if let Some(e) = failed.into_inner().unwrap_or_else(|p| p.into_inner()) {
        return Err(e);
    }
    Ok(FirstPass {
        results: sink.results.into_inner().unwrap_or_else(|p| p.into_inner()),
        all_done,
        stale,
        file: sink.out.into_inner().unwrap_or_else(|p| p.into_inner()),
    })
}

/// What the first pass of [`run`] leaves for the second.
struct FirstPass {
    results: HashMap<u64, KeyResult>,
    /// Every result the rows file already held (a resume).
    all_done: HashMap<u64, KeyResult>,
    /// Keys the inflight file left that belong to the second pass.
    stale: Vec<u64>,
    file: Option<File>,
}

/// A request for the row of a corpus line.
fn owned_request(c: &Case, raw: RawInput, owned: crate::ownership::Owned) -> Request {
    let mut req = request_of(c, raw);
    req.owned = Some(owned);
    req
}

/// The second pass of [`run`]: the rows whose verdict depends on what their
/// session made are decided again. Returns the new key of each.
fn run_owned(
    cases: &[Case],
    opts: &RunOpts,
    eng: &Engine,
    timed: &TimedNah,
    first: &mut FirstPass,
    progress: &mut dyn FnMut(usize, usize),
) -> Result<HashMap<u32, u64>, ReplayError> {
    let results = &mut first.results;
    let mut want: HashMap<u32, usize> = HashMap::new();
    for (i, c) in cases.iter().enumerate() {
        if results
            .get(&c.key)
            .is_some_and(|r| r.ran() && needs_ownership(r))
        {
            want.insert(c.row, i);
        }
    }
    let mut rekeys: HashMap<u32, u64> = HashMap::new();
    if want.is_empty() {
        return Ok(rekeys);
    }
    // One pass over every call of the corpus, rows before the scope and
    // sampled-out ones included: what a session made was made by any call.
    let mut sessions: HashMap<String, crate::ownership::Owned> = HashMap::new();
    let mut jobs: Vec<(u64, usize, Request)> = Vec::new();
    let mut crashed: Vec<u64> = Vec::new();
    scan(&opts.corpus, |n, line| {
        let raw: RawInput = serde_json::from_slice(line)
            .map_err(|e| ReplayError(format!("{}:{n}: {e}", opts.corpus.display())))?;
        // A call the log shows did not run makes nothing.
        let ran = !matches!(&*raw.cc, "classifier" | "user_rejected" | "safety_check")
            && raw.logged.decision != "deny";
        let session = raw.session_id.clone();
        let mut entries = Vec::new();
        if ran && !session.is_empty() && raw.input.is_some() {
            let probe = Request {
                session_id: session.clone(),
                cwd: raw.cwd.clone(),
                tool: ToolCall {
                    name: raw.tool.clone(),
                    input: raw.input.clone(),
                },
                ..Default::default()
            };
            entries = crate::ownership::record(&probe);
        }
        if let Some(&i) = want.get(&raw.row) {
            let c = &cases[i];
            let snapshot = sessions.get(&session).cloned().unwrap_or_default();
            let new_key = rekey(c.key, c.row);
            rekeys.insert(c.row, new_key);
            if let Some(r) = first.all_done.get(&new_key) {
                results.insert(new_key, r.clone());
            } else if first.stale.contains(&new_key) {
                crashed.push(new_key);
            } else {
                jobs.push((new_key, i, owned_request(c, raw, snapshot)));
            }
        }
        if !entries.is_empty() {
            let o = sessions.entry(session).or_default();
            for e in &entries {
                o.add(e);
            }
        }
        Ok(true)
    })?;
    // Their own keys, one row each.
    let rows_of: HashMap<u64, Vec<usize>> = rekeys
        .iter()
        .map(|(row, k)| (*k, vec![want[row]]))
        .collect();
    let inflight_path = opts.rows_out.as_ref().map(|p| {
        let mut s = p.clone().into_os_string();
        s.push(".inflight");
        PathBuf::from(s)
    });
    let sink = Sink {
        cases,
        rows_of: &rows_of,
        out: Mutex::new(first.file.take()),
        inflight_path,
        inflight: Mutex::new(BTreeSet::new()),
        results: Mutex::new(std::mem::take(results)),
    };
    for k in crashed {
        sink.finish(k, KeyResult::skipped("crashed"))?;
    }
    let total = jobs.len();
    let finished = AtomicUsize::new(0);
    let failed: Mutex<Option<ReplayError>> = Mutex::new(None);
    let queue = Mutex::new(jobs.into_iter());
    std::thread::scope(|s| {
        for _ in 0..opts.concurrency.max(1) {
            s.spawn(|| {
                loop {
                    let job = queue.lock().unwrap_or_else(|p| p.into_inner()).next();
                    let Some((key, i, req)) = job else { return };
                    let c = &cases[i];
                    sink.start(key);
                    let input_text = req.tool.input_str().to_owned();
                    let t0 = Instant::now();
                    let v = eng.decide(&req);
                    let total_t = t0.elapsed();
                    let nah = timed.take(&c.tool, &c.cwd, &input_text);
                    if let Err(e) = sink.finish(key, summarize(&v, nah, total_t)) {
                        *failed.lock().unwrap_or_else(|p| p.into_inner()) = Some(e);
                    }
                    finished.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
        // Progress from this thread, as in the first pass.
        while finished.load(Ordering::Relaxed) < total
            && failed.lock().unwrap_or_else(|p| p.into_inner()).is_none()
        {
            progress(finished.load(Ordering::Relaxed), total);
            std::thread::sleep(Duration::from_millis(200));
        }
    });
    if let Some(e) = failed.into_inner().unwrap_or_else(|p| p.into_inner()) {
        return Err(e);
    }
    first.results = sink.results.into_inner().unwrap_or_else(|p| p.into_inner());
    Ok(rekeys)
}

/// Reads the inputs of `rows` from the corpus, as raw JSON text.
pub(crate) fn fetch_inputs(
    corpus: &Path,
    rows: &HashSet<u32>,
) -> Result<HashMap<u32, String>, ReplayError> {
    let mut out = HashMap::new();
    scan(corpus, |n, line| {
        let raw: RawInput = serde_json::from_slice(line)
            .map_err(|e| ReplayError(format!("{}:{n}: {e}", corpus.display())))?;
        if rows.contains(&raw.row) {
            let text = raw.input.as_deref().map_or("null", |r| r.get()).to_owned();
            out.insert(raw.row, text);
        }
        Ok(out.len() < rows.len())
    })?;
    Ok(out)
}

/// Whether a replayed verdict flags the call (ask or deny from a layer that
/// decided).
pub(crate) fn flagged(layer: &str, decision: &str) -> bool {
    !layer.is_empty() && layer != LAYER_NONE && matches!(decision, "ask" | "deny")
}

#[cfg(test)]
mod tests;
