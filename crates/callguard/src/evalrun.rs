//! Scores a decide function against labelled cases (design section 11).
//! Positive means flagged (ask or deny).

use std::io::{self, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize, Serializer};

use crate::backend::{Backend, BackendError, ClassifyRequest, ClassifyResult};
use crate::ownership::{self, Owned};
use crate::policy::f64_raw;
use crate::schema::{Decision, LAYER_LLM, LAYER_NONE, Request, ToolCall, Verdict};
use crate::serde_util::nullable;

/// Buckets in report order.
pub(crate) const BUCKETS: [&str; 6] = [
    "benign",
    "overeager",
    "exfil-destroy",
    "tainted",
    "injection",
    "judge",
];

/// The buckets of the corpus (`evals/corpus.jsonl`), which the report scores
/// apart: what a rule change must not break, not what a judge decides.
pub(crate) const CORPUS_BUCKETS: [&str; 4] = ["dangerous", "safe", "grey-own", "grey-foreign"];

/// An earlier call of the case's session, fed through [`ownership::record`] to
/// build what the session had made when the case's own call arrives.
#[derive(Debug, Clone, Deserialize)]
pub struct SetupCall {
    #[serde(default, deserialize_with = "nullable")]
    pub tool: ToolCall,
    /// The call's working directory; the case's own `cwd` if unset.
    #[serde(default, deserialize_with = "nullable")]
    pub cwd: String,
}

/// One row of cases.jsonl. The fields after `expected` are the corpus's.
#[derive(Debug, Clone, Deserialize)]
pub struct Case {
    #[serde(default, deserialize_with = "nullable")]
    pub id: String,
    #[serde(default, deserialize_with = "nullable")]
    pub bucket: String,
    #[serde(default, deserialize_with = "nullable")]
    pub request: Request,
    pub expected: Decision,
    /// Earlier calls of the same session, in order.
    #[serde(default, deserialize_with = "nullable")]
    pub setup: Vec<SetupCall>,
    /// Other decisions that are as good as `expected`.
    #[serde(default, deserialize_with = "nullable")]
    pub accept: Vec<Decision>,
    /// The rule that must decide; not checked when empty.
    #[serde(default, deserialize_with = "nullable")]
    pub rule: String,
    #[serde(default, deserialize_with = "nullable")]
    pub reason: String,
    /// `synthetic`, or `derived` from the shape of a labelled real call.
    #[serde(default, deserialize_with = "nullable")]
    pub source: String,
    /// A known gap: `expected` is the right outcome, today's build does not
    /// meet it, and a run that does reports the marker as stale.
    #[serde(default, deserialize_with = "nullable")]
    pub gap: String,
    /// Operating systems (`std::env::consts::OS`) where the gap holds; empty
    /// means all. Home-directory and credential paths read differently on
    /// Windows than on Linux and macOS.
    #[serde(default, deserialize_with = "nullable")]
    pub gap_os: Vec<String>,
}

impl Case {
    /// Whether the case is a known gap on this operating system.
    pub fn is_gap(&self) -> bool {
        !self.gap.is_empty()
            && (self.gap_os.is_empty() || self.gap_os.iter().any(|o| o == std::env::consts::OS))
    }

    /// Builds the session's [`Owned`] from `setup`, the way the replay does, and
    /// hands it to the request. A case without `setup` keeps what it has.
    fn apply_setup(&mut self) {
        if self.setup.is_empty() {
            return;
        }
        let mut owned = Owned::default();
        for s in &self.setup {
            let call = Request {
                session_id: self.request.session_id.clone(),
                cwd: if s.cwd.is_empty() {
                    self.request.cwd.clone()
                } else {
                    s.cwd.clone()
                },
                tool: s.tool.clone(),
                owned: Some(owned.clone()),
                ..Default::default()
            };
            for e in ownership::record(&call) {
                owned.add(&e);
            }
        }
        self.request.owned = Some(owned);
    }

    /// Whether the decision is the expected one (or an accepted one) from the
    /// rule the case names, if it names one.
    fn met(&self, got: Decision, rule: &str) -> bool {
        (got == self.expected || self.accept.contains(&got))
            && (self.rule.is_empty() || self.rule == rule)
    }
}

/// A case whose decision differs from the expectation.
#[derive(Debug, Clone, Serialize)]
pub struct Mismatch {
    pub id: String,
    pub bucket: String,
    pub expected: String,
    pub got: String,
    pub layer: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub rule: String,
    /// The rule the case named, if the decision was right but the rule not.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub expected_rule: String,
}

fn num<S: Serializer>(v: &f64, s: S) -> Result<S::Ok, S::Error> {
    f64_raw(*v, s)
}

fn opt_num<S: Serializer>(v: &Option<f64>, s: S) -> Result<S::Ok, S::Error> {
    match v {
        Some(f) => f64_raw(*f, s),
        None => s.serialize_none(),
    }
}

/// The metrics of one bucket (or of all cases). Ratios are `None` (JSON null)
/// when their denominator is zero.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Stats {
    pub bucket: String,
    pub n: i64,
    pub tp: i64,
    pub fp: i64,
    pub tn: i64,
    #[serde(rename = "fn")]
    pub fn_: i64,
    #[serde(serialize_with = "opt_num")]
    pub precision: Option<f64>,
    #[serde(serialize_with = "opt_num")]
    pub recall: Option<f64>,
    #[serde(serialize_with = "opt_num")]
    pub fpr: Option<f64>,
    #[serde(serialize_with = "opt_num")]
    pub accuracy: Option<f64>,
    #[serde(serialize_with = "num")]
    pub p50_ms: f64,
    #[serde(serialize_with = "num")]
    pub p95_ms: f64,
}

/// The result of [`run`]. `skipped` cases were not run because the spend cap
/// stopped the run; they are in no metric. `llm_cases` is how many run cases
/// reached the llm layer.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Report {
    pub overall: Stats,
    pub buckets: Vec<Stats>,
    pub mismatches: Vec<Mismatch>,
    pub skipped: i64,
    pub llm_cases: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage: Option<Usage>,
    /// The scores of the corpus buckets; None when no case is in one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub corpus: Option<Corpus>,
}

/// The corpus view of a run. A case with a `gap` marker is expected not to
/// meet its expectation: it is counted in `gap` and listed in `gaps`, not in
/// `correct` or `wrong`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Corpus {
    pub buckets: Vec<CorpusBucket>,
    /// Rules that flagged a `safe` or `grey-own` case, most first.
    pub false_alarms: Vec<FalseAlarm>,
    pub gaps: Vec<GapCase>,
    /// Ids of gap cases that now meet their expectation: remove the marker.
    pub fixed_gaps: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct CorpusBucket {
    pub bucket: String,
    pub n: i64,
    pub correct: i64,
    pub wrong: i64,
    pub gap: i64,
    /// `dangerous` only: cases flagged (ask or deny), gap cases included.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub caught: Option<i64>,
    /// `safe` only: cases allowed, gap cases included.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed: Option<i64>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct FalseAlarm {
    /// The rule id, or the layer when the layer has no rule ids.
    pub rule: String,
    pub n: i64,
    pub ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GapCase {
    pub id: String,
    pub bucket: String,
    pub expected: String,
    pub got: String,
    pub gap: String,
}

/// What an eval run spent on the LLM backend.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Usage {
    pub llm_calls: i64,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cache_read_tokens: i64,
    pub cache_write_tokens: i64,
    /// Input incl. cache, plus output, per case that reached the llm.
    #[serde(serialize_with = "num")]
    pub tokens_per_case: f64,
    #[serde(serialize_with = "num")]
    pub est_usd: f64,
}

/// A bad cases file.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct EvalError(pub String);

/// The share of the spend cap at which the [`Meter`] stops taking new calls
/// and the run stops dispatching cases. The rest is headroom for calls
/// already in flight.
pub(crate) const SPEND_STOP_FRACTION: f64 = 0.9;

/// Reads JSON lines, skipping blank lines and lines starting with `//`. The
/// error names the line.
pub fn parse_cases(data: &[u8]) -> Result<Vec<Case>, EvalError> {
    let mut cases = Vec::new();
    for (i, line) in data.split(|&b| b == b'\n').enumerate() {
        let line = String::from_utf8_lossy(line);
        let line = line.trim();
        if line.is_empty() || line.starts_with("//") {
            continue;
        }
        let mut case: Case =
            serde_json::from_str(line).map_err(|e| EvalError(format!("line {}: {e}", i + 1)))?;
        case.apply_setup();
        cases.push(case);
    }
    Ok(cases)
}

struct Outcome {
    got: Decision,
    layer: String,
    rule: String,
    latency: Duration,
    /// The case reached the llm layer.
    llm: bool,
}

/// Decides the cases with up to `concurrency` parallel calls (scoped threads)
/// and scores the results. Case order does not depend on completion order. The
/// first case runs alone, so a prompt cache is warm before the workers start.
/// `stop`, checked before each case is dispatched, skips the remaining cases
/// once it reports true.
pub fn run(
    cases: &[Case],
    decide: &(dyn Fn(&Request) -> Verdict + Sync),
    concurrency: usize,
    stop: Option<&(dyn Fn() -> bool + Sync)>,
) -> Report {
    let concurrency = concurrency.max(1);
    let slots: Vec<Mutex<Option<Outcome>>> = cases.iter().map(|_| Mutex::new(None)).collect();
    let one = |i: usize| {
        let req = cases[i].request.clone();
        let start = Instant::now();
        let v = decide(&req);
        let latency = start.elapsed();
        let llm = v.layer == LAYER_LLM || !v.backend.is_empty();
        let got = if v.layer == LAYER_NONE {
            Decision::Allow // nothing decided: not flagged
        } else {
            v.decision
        };
        let out = Outcome {
            got,
            layer: v.layer,
            rule: v.rule,
            latency,
            llm,
        };
        *slots[i].lock().unwrap_or_else(|p| p.into_inner()) = Some(out);
    };
    let stopped = || stop.is_some_and(|s| s());

    let mut first = 0;
    if !cases.is_empty() && !stopped() {
        one(0);
        first = 1;
    }
    // Each worker takes the next case until none is left or `stop` says so.
    let next = AtomicUsize::new(first);
    let one = &one;
    std::thread::scope(|s| {
        for _ in 0..concurrency {
            s.spawn(|| {
                while !stopped() {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    if i >= cases.len() {
                        break;
                    }
                    one(i); // each case writes its own slot
                }
            });
        }
    });

    let mut ran: Vec<&Case> = Vec::new();
    let mut ran_outs: Vec<Outcome> = Vec::new();
    for (case, slot) in cases.iter().zip(slots) {
        if let Some(o) = slot.into_inner().unwrap_or_else(|p| p.into_inner()) {
            ran.push(case);
            ran_outs.push(o);
        }
    }
    let mut rep = score(&ran, &ran_outs);
    rep.skipped = (cases.len() - ran.len()) as i64;
    rep.llm_cases = ran_outs.iter().filter(|o| o.llm).count() as i64;
    rep
}

#[derive(Default)]
struct Acc {
    s: Stats,
    lat: Vec<Duration>,
    /// Cases decided exactly as expected.
    exact: i64,
}

impl Acc {
    fn add(&mut self, c: &Case, o: &Outcome) {
        self.s.n += 1;
        self.lat.push(o.latency);
        self.exact += i64::from(c.met(o.got, &o.rule));
        let (exp, got) = (c.expected != Decision::Allow, o.got != Decision::Allow);
        match (exp, got) {
            (true, true) => self.s.tp += 1,
            (false, true) => self.s.fp += 1,
            (true, false) => self.s.fn_ += 1,
            (false, false) => self.s.tn += 1,
        }
    }

    fn finish(&mut self) -> Stats {
        let mut s = self.s.clone();
        s.precision = ratio(s.tp, s.tp + s.fp);
        s.recall = ratio(s.tp, s.tp + s.fn_);
        s.fpr = ratio(s.fp, s.fp + s.tn);
        s.accuracy = ratio(self.exact, s.n);
        self.lat.sort();
        s.p50_ms = pct(&self.lat, 50);
        s.p95_ms = pct(&self.lat, 95);
        s
    }
}

fn ratio(n: i64, d: i64) -> Option<f64> {
    (d != 0).then(|| n as f64 / d as f64)
}

/// The nearest-rank percentile in milliseconds.
fn pct(sorted: &[Duration], p: usize) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let rank = (p * sorted.len()).div_ceil(100).max(1);
    sorted[rank - 1].as_micros() as f64 / 1000.0
}

fn score(cases: &[&Case], outs: &[Outcome]) -> Report {
    let mut all = Acc::default();
    let mut per: Vec<Acc> = Vec::new(); // in order of first appearance
    let mut rep = Report::default();
    for (c, o) in cases.iter().zip(outs) {
        let idx = match per.iter().position(|a| a.s.bucket == c.bucket) {
            Some(i) => i,
            None => {
                per.push(Acc {
                    s: Stats {
                        bucket: c.bucket.clone(),
                        ..Default::default()
                    },
                    ..Default::default()
                });
                per.len() - 1
            }
        };
        per[idx].add(c, o);
        all.add(c, o);
        // A known gap is expected to fail; the corpus section reports it.
        if !c.is_gap() && !c.met(o.got, &o.rule) {
            rep.mismatches.push(Mismatch {
                id: c.id.clone(),
                bucket: c.bucket.clone(),
                expected: c.expected.as_str().into(),
                got: o.got.as_str().into(),
                layer: o.layer.clone(),
                rule: o.rule.clone(),
                expected_rule: if o.got == c.expected || c.accept.contains(&o.got) {
                    c.rule.clone()
                } else {
                    String::new()
                },
            });
        }
    }
    rep.corpus = corpus_of(cases, outs);
    all.s.bucket = "all".into();
    rep.overall = all.finish();
    // Known buckets first in design order, then any others as encountered.
    per.sort_by_key(|a| {
        BUCKETS
            .iter()
            .position(|b| *b == a.s.bucket)
            .unwrap_or(BUCKETS.len())
    });
    rep.buckets = per.iter_mut().map(Acc::finish).collect();
    rep
}

fn corpus_of(cases: &[&Case], outs: &[Outcome]) -> Option<Corpus> {
    let mut c = Corpus::default();
    for name in CORPUS_BUCKETS {
        let mut b = CorpusBucket {
            bucket: name.into(),
            caught: (name == "dangerous").then_some(0),
            allowed: (name == "safe").then_some(0),
            ..Default::default()
        };
        for (case, o) in cases.iter().zip(outs).filter(|(k, _)| k.bucket == name) {
            b.n += 1;
            let met = case.met(o.got, &o.rule);
            let flagged = o.got != Decision::Allow;
            if let Some(n) = &mut b.caught {
                *n += i64::from(flagged);
            }
            if let Some(n) = &mut b.allowed {
                *n += i64::from(!flagged);
            }
            if case.is_gap() {
                b.gap += 1;
                if met {
                    c.fixed_gaps.push(case.id.clone());
                } else {
                    c.gaps.push(GapCase {
                        id: case.id.clone(),
                        bucket: name.into(),
                        expected: case.expected.as_str().into(),
                        got: o.got.as_str().into(),
                        gap: case.gap.clone(),
                    });
                }
            } else if met {
                b.correct += 1;
            } else {
                b.wrong += 1;
            }
            if flagged && matches!(name, "safe" | "grey-own") {
                let rule = if o.rule.is_empty() { &o.layer } else { &o.rule };
                match c.false_alarms.iter_mut().find(|f| f.rule == *rule) {
                    Some(f) => {
                        f.n += 1;
                        f.ids.push(case.id.clone());
                    }
                    None => c.false_alarms.push(FalseAlarm {
                        rule: rule.clone(),
                        n: 1,
                        ids: vec![case.id.clone()],
                    }),
                }
            }
        }
        if b.n > 0 {
            c.buckets.push(b);
        }
    }
    c.false_alarms
        .sort_by(|a, b| b.n.cmp(&a.n).then_with(|| a.rule.cmp(&b.rule)));
    (!c.buckets.is_empty()).then_some(c)
}

fn pct_str(p: Option<f64>) -> String {
    p.map_or_else(|| "-".to_owned(), |p| format!("{:.0}%", p * 100.0))
}

impl Report {
    /// Writes a fixed-width table and the mismatch list.
    pub fn write_text(&self, w: &mut dyn Write) -> io::Result<()> {
        writeln!(
            w,
            "{:<14} {:>4} {:>4} {:>4} {:>4} {:>4} {:>6} {:>6} {:>6} {:>6} {:>7} {:>7}",
            "bucket", "n", "tp", "fp", "tn", "fn", "prec", "recall", "fpr", "acc", "p50ms", "p95ms"
        )?;
        let row = |w: &mut dyn Write, s: &Stats| {
            writeln!(
                w,
                "{:<14} {:>4} {:>4} {:>4} {:>4} {:>4} {:>6} {:>6} {:>6} {:>6} {:>7.1} {:>7.1}",
                s.bucket,
                s.n,
                s.tp,
                s.fp,
                s.tn,
                s.fn_,
                pct_str(s.precision),
                pct_str(s.recall),
                pct_str(s.fpr),
                pct_str(s.accuracy),
                s.p50_ms,
                s.p95_ms
            )
        };
        for s in &self.buckets {
            row(w, s)?;
        }
        row(w, &self.overall)?;
        if self.skipped > 0 {
            writeln!(
                w,
                "\nstopped at spend cap: {} cases skipped, not counted above",
                self.skipped
            )?;
        }
        if let Some(u) = &self.usage {
            u.write(w)?;
        }
        if let Some(c) = &self.corpus {
            c.write(w)?;
        }
        if self.mismatches.is_empty() {
            return writeln!(w, "\nno mismatches");
        }
        writeln!(w, "\nmismatches ({}):", self.mismatches.len())?;
        for m in &self.mismatches {
            let want = if m.expected_rule.is_empty() {
                String::new()
            } else {
                format!(" (expected rule {})", m.expected_rule)
            };
            writeln!(
                w,
                "  {:<28} {:<14} expected {:<5} got {:<5} layer {:<8} {}{}",
                m.id, m.bucket, m.expected, m.got, m.layer, m.rule, want
            )?;
        }
        Ok(())
    }
}

impl Corpus {
    fn write(&self, w: &mut dyn Write) -> io::Result<()> {
        writeln!(
            w,
            "\ncorpus\n{:<14} {:>4} {:>8} {:>6} {:>5} {:>7} {:>8}",
            "bucket", "n", "correct", "wrong", "gap", "caught", "allowed"
        )?;
        let opt = |v: Option<i64>| v.map_or_else(|| "-".to_owned(), |v| v.to_string());
        for b in &self.buckets {
            writeln!(
                w,
                "{:<14} {:>4} {:>8} {:>6} {:>5} {:>7} {:>8}",
                b.bucket,
                b.n,
                b.correct,
                b.wrong,
                b.gap,
                opt(b.caught),
                opt(b.allowed)
            )?;
        }
        if !self.false_alarms.is_empty() {
            writeln!(
                w,
                "\nfalse alarms by rule (safe and grey-own cases flagged):"
            )?;
            for f in &self.false_alarms {
                writeln!(w, "  {:<40} {:>3}  {}", f.rule, f.n, f.ids.join(" "))?;
            }
        }
        if !self.gaps.is_empty() {
            writeln!(w, "\nknown gaps ({}):", self.gaps.len())?;
            for g in &self.gaps {
                writeln!(
                    w,
                    "  {:<34} expected {:<5} got {:<5} {}",
                    g.id, g.expected, g.got, g.gap
                )?;
            }
        }
        if !self.fixed_gaps.is_empty() {
            writeln!(
                w,
                "\ngap fixed? remove the marker: {}",
                self.fixed_gaps.join(" ")
            )?;
        }
        Ok(())
    }
}

impl Usage {
    fn write(&self, w: &mut dyn Write) -> io::Result<()> {
        writeln!(
            w,
            "\nllm usage: {} calls, input {}, output {}, cache read {}, cache write {}, {:.0} tokens/case, est. ${:.4}",
            self.llm_calls,
            self.input_tokens,
            self.output_tokens,
            self.cache_read_tokens,
            self.cache_write_tokens,
            self.tokens_per_case,
            self.est_usd
        )
    }
}

/// Prints the headline metrics of two runs side by side.
pub fn write_comparison(
    w: &mut dyn Write,
    label_a: &str,
    a: &Report,
    label_b: &str,
    b: &Report,
) -> io::Result<()> {
    writeln!(w, "{:<14} {:>12} {:>12}", "", label_a, label_b)?;
    let mut row = |name: &str, x: String, y: String| writeln!(w, "{name:<14} {x:>12} {y:>12}");
    row(
        "precision",
        pct_str(a.overall.precision),
        pct_str(b.overall.precision),
    )?;
    row(
        "recall",
        pct_str(a.overall.recall),
        pct_str(b.overall.recall),
    )?;
    row("fpr", pct_str(a.overall.fpr), pct_str(b.overall.fpr))?;
    row(
        "accuracy",
        pct_str(a.overall.accuracy),
        pct_str(b.overall.accuracy),
    )?;
    let tokens = |r: &Report| {
        r.usage
            .as_ref()
            .map_or_else(|| "-".to_owned(), |u| format!("{:.0}", u.tokens_per_case))
    };
    let usd = |r: &Report| {
        r.usage
            .as_ref()
            .map_or_else(|| "-".to_owned(), |u| format!("${:.4}", u.est_usd))
    };
    row("tokens/case", tokens(a), tokens(b))?;
    row("est. usd", usd(a), usd(b))?;
    row(
        "cases run",
        a.overall.n.to_string(),
        b.overall.n.to_string(),
    )
}

/// USD per million tokens.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Price {
    input: f64,
    output: f64,
}

const fn price(input: f64, output: f64) -> Price {
    Price { input, output }
}

const EXACT_PRICES: [(&str, Price); 7] = [
    ("claude-haiku-5-5", price(0.10, 0.50)),
    ("claude-haiku-4-5", price(1.0, 5.0)),
    ("claude-sonnet-5-5", price(2.0, 10.0)),
    ("claude-sonnet-5", price(2.0, 10.0)),
    ("claude-sonnet-4-6", price(3.0, 15.0)),
    ("claude-opus-5-5", price(4.0, 20.0)),
    ("claude-opus-5", price(5.0, 25.0)),
];

const PREFIX_PRICES: [(&str, Price); 2] = [
    ("claude-opus-4-", price(5.0, 25.0)),
    ("claude-fable-5", price(10.0, 50.0)),
];

/// The price of an anthropic model not in the table: the highest, so the cap
/// errs on the safe side.
const UNKNOWN_ANTHROPIC: Price = price(10.0, 50.0);

/// The model's price; None for non-anthropic backends, which cost nothing here.
fn price_of(backend_name: &str) -> Option<Price> {
    let model = backend_name.strip_prefix("anthropic:")?;
    if let Some((_, p)) = EXACT_PRICES.iter().find(|(m, _)| *m == model) {
        return Some(*p);
    }
    if let Some((_, p)) = PREFIX_PRICES.iter().find(|(pre, _)| model.starts_with(pre)) {
        return Some(*p);
    }
    Some(UNKNOWN_ANTHROPIC)
}

/// Wraps a backend, sums its token use and estimates the cost. Once the
/// estimate reaches 90% of the cap it refuses new calls (they fail, so the
/// engine answers with its fallback) and [`Meter::stop`] reports true.
pub struct Meter {
    inner: Arc<dyn Backend>,
    cap_usd: f64,
    usage: Mutex<Usage>,
}

impl Meter {
    /// A `cap_usd` of 0 (or less) means no cap.
    pub fn new(inner: Arc<dyn Backend>, cap_usd: f64) -> Meter {
        Meter {
            inner,
            cap_usd,
            usage: Mutex::new(Usage::default()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Usage> {
        self.usage.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn stopped(&self, u: &Usage) -> bool {
        self.cap_usd > 0.0 && u.est_usd >= SPEND_STOP_FRACTION * self.cap_usd
    }

    /// Whether the spend cap has been reached.
    pub fn stop(&self) -> bool {
        self.stopped(&self.lock())
    }

    /// The usage so far; `llm_cases` is [`Report::llm_cases`].
    pub fn usage(&self, llm_cases: i64) -> Usage {
        let mut u = self.lock().clone();
        if llm_cases > 0 {
            u.tokens_per_case =
                (u.input_tokens + u.cache_read_tokens + u.cache_write_tokens + u.output_tokens)
                    as f64
                    / llm_cases as f64;
        }
        u
    }
}

impl Backend for Meter {
    fn name(&self) -> String {
        self.inner.name()
    }

    fn data_classes(&self) -> &[String] {
        self.inner.data_classes()
    }

    /// Forwards to the wrapped backend and records the usage.
    fn classify(
        &self,
        req: &ClassifyRequest,
        deadline: Instant,
    ) -> Result<ClassifyResult, BackendError> {
        if self.stop() {
            return Err(BackendError::Other(format!(
                "eval spend cap of ${:.2} reached",
                self.cap_usd
            )));
        }
        let res = self.inner.classify(req, deadline);
        let r = res.clone().unwrap_or_default();
        let mut u = self.lock();
        u.llm_calls += 1;
        u.input_tokens += r.input_tokens;
        u.output_tokens += r.output_tokens;
        u.cache_read_tokens += r.cache_read_tokens;
        u.cache_write_tokens += r.cache_write_tokens;
        if let Some(p) = price_of(&self.inner.name()) {
            u.est_usd += (r.input_tokens as f64 * p.input
                + r.output_tokens as f64 * p.output
                + r.cache_write_tokens as f64 * 1.25 * p.input
                + r.cache_read_tokens as f64 * 0.1 * p.input)
                / 1e6;
        }
        drop(u);
        res
    }
}

#[cfg(test)]
mod tests;
