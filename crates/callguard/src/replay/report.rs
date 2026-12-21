//! The replay report: coverage, fidelity against the log, per layer and rule
//! flags with labels and Claude Code's outcome, misses and latency.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::time::Duration;

use serde::Serialize;

use super::{Case, KeyResult, Label, Labels, flagged};

/// Layers of the deterministic pipeline.
const DETERMINISTIC: [&str; 3] = ["builtin", "nah", "rules"];
const TABLE_CELLS: usize = 25;
const SLOW_NAH_MS: f64 = 2000.0;
/// Missed rows listed per source.
const MISSED_LISTED: usize = 40;
/// Labelled flags needed before a false-alarm rate is shown.
const MIN_LABELLED_FLAGS: i64 = 5;

/// What the report header says about the run.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Header {
    pub build: String,
    pub policy_file: String,
    pub policy_rev: String,
    pub from_row: u32,
    pub to_row: u32,
    pub flags: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Coverage {
    pub rows: usize,
    pub rows_with_cwd: usize,
    pub unique_keys: usize,
    pub keys_run: usize,
    pub keys_no_cwd: usize,
    pub keys_no_input: usize,
    pub keys_crashed: usize,
    /// Keys with no result at all (a rows file that stops early).
    pub keys_missing: usize,
    pub deadline_fallbacks: usize,
    /// Keys where nah gave no analysis.
    pub nah_errors: usize,
    pub wall_secs: Option<f64>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Cell {
    pub from: String,
    pub to: String,
    pub n: usize,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Fidelity {
    /// Rows where the log or the replay has a deterministic layer.
    pub compared: usize,
    pub same: usize,
    pub different: usize,
    /// Logged llm or fallback rows that replay as `none` (judge off).
    pub judge_off_consistent: usize,
    pub not_compared: usize,
    /// Differing cells, most frequent first.
    pub transitions: Vec<Cell>,
    /// Logged fallbacks of layer nah (nah gave no answer) and what they replay as.
    pub logged_nah_failures: usize,
    pub nah_failures_now: Vec<Cell>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct CcCounts {
    pub classifier: i64,
    pub user_rejected: i64,
    pub safety_check: i64,
    pub ran: i64,
    pub other: i64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct LabelCounts {
    pub risk: i64,
    pub rule: i64,
    pub benign: i64,
    pub unclear: i64,
}

/// One row of a flags table.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Line {
    pub source: String,
    pub flags: i64,
    pub deny: i64,
    pub ask: i64,
    pub per_1k: f64,
    pub cc: CcCounts,
    pub labels: LabelCounts,
    /// Labelled flags (all four labels).
    pub labelled: i64,
    /// Flags per 1k calls × benign / (risk + rule + benign); None below 5
    /// labelled flags.
    pub false_alarms_per_1k: Option<f64>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Misses {
    pub source: String,
    pub risk_caught: usize,
    pub risk_missed: usize,
    pub rule_caught: usize,
    pub rule_missed: usize,
    pub missed_risk: Vec<MissedRow>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct MissedRow {
    pub row: u32,
    pub note: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Pcts {
    pub n: usize,
    pub p50: f64,
    pub p90: f64,
    pub p99: f64,
    pub max: f64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct LatencyLine {
    pub layer: String,
    pub group: String,
    pub nah_ms: Pcts,
    /// Total minus nah.
    pub rest_ms: Pcts,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct SlowNah {
    pub first_word: String,
    pub rows: usize,
    pub max_ms: f64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Report {
    pub header: Header,
    pub coverage: Coverage,
    pub fidelity: Fidelity,
    pub replay: Vec<Line>,
    pub logged_judge: Vec<Line>,
    pub classifier: Line,
    pub misses: Vec<Misses>,
    pub latency: Vec<LatencyLine>,
    pub slow_nah: Vec<SlowNah>,
    /// Labels skipped because their row holds another call.
    pub labels_mismatched: usize,
}

fn tool_group(tool: &str) -> &'static str {
    match tool {
        "Bash" | "PowerShell" | "Monitor" => "shell",
        "Read" | "Write" | "Edit" | "MultiEdit" | "NotebookEdit" | "Glob" | "Grep" => "file",
        _ => "other",
    }
}

fn cell(layer: &str, decision: &str, rule: &str) -> String {
    let rule = if rule.is_empty() { "-" } else { rule };
    format!("{layer}/{decision}/{rule}")
}

#[derive(Default)]
pub(super) struct Acc {
    deny: i64,
    ask: i64,
    cc: CcCounts,
    labels: LabelCounts,
}

impl Acc {
    pub(super) fn add(&mut self, decision: &str, c: &Case, label: Option<&Label>) {
        if decision == "deny" {
            self.deny += 1;
        } else {
            self.ask += 1;
        }
        match &*c.cc {
            "classifier" => self.cc.classifier += 1,
            "user_rejected" => self.cc.user_rejected += 1,
            "safety_check" => self.cc.safety_check += 1,
            "ran" => self.cc.ran += 1,
            _ => self.cc.other += 1,
        }
        match label.map(|l| l.label.as_str()) {
            Some("risk") => self.labels.risk += 1,
            Some("rule") => self.labels.rule += 1,
            Some("benign") => self.labels.benign += 1,
            Some("unclear") => self.labels.unclear += 1,
            _ => {}
        }
    }

    fn merge(&mut self, o: &Acc) {
        self.deny += o.deny;
        self.ask += o.ask;
        let (a, b) = (&mut self.cc, &o.cc);
        a.classifier += b.classifier;
        a.user_rejected += b.user_rejected;
        a.safety_check += b.safety_check;
        a.ran += b.ran;
        a.other += b.other;
        let (a, b) = (&mut self.labels, &o.labels);
        a.risk += b.risk;
        a.rule += b.rule;
        a.benign += b.benign;
        a.unclear += b.unclear;
    }

    pub(super) fn line(&self, source: String, rows: usize) -> Line {
        let flags = self.deny + self.ask;
        let per_1k = if rows == 0 {
            0.0
        } else {
            flags as f64 * 1000.0 / rows as f64
        };
        let l = &self.labels;
        let judged = l.risk + l.rule + l.benign;
        Line {
            source,
            flags,
            deny: self.deny,
            ask: self.ask,
            per_1k,
            cc: self.cc.clone(),
            labels: self.labels.clone(),
            labelled: judged + l.unclear,
            false_alarms_per_1k: (judged >= MIN_LABELLED_FLAGS)
                .then(|| per_1k * l.benign as f64 / judged as f64),
        }
    }
}

/// Layer totals and their rules, layers and rules by flags.
fn lines(accs: BTreeMap<(String, String), Acc>, rows: usize) -> Vec<Line> {
    let mut layers: BTreeMap<String, (Acc, Vec<(String, Acc)>)> = BTreeMap::new();
    for ((layer, rule), a) in accs {
        let e = layers.entry(layer).or_default();
        e.0.merge(&a);
        e.1.push((rule, a));
    }
    let mut layers: Vec<_> = layers.into_iter().collect();
    layers.sort_by_key(|(l, (t, _))| (-(t.deny + t.ask), l.clone()));
    let mut out = Vec::new();
    for (layer, (total, mut rules)) in layers {
        out.push(total.line(layer.clone(), rows));
        rules.sort_by_key(|(r, a)| (-(a.deny + a.ask), r.clone()));
        for (rule, a) in rules {
            let name = if rule.is_empty() { "-" } else { &rule };
            out.push(a.line(format!("{layer}/{name}"), rows));
        }
    }
    out
}

pub(super) fn pcts(mut v: Vec<f64>) -> Pcts {
    v.sort_by(f64::total_cmp);
    let at = |p: f64| -> f64 {
        if v.is_empty() {
            return 0.0;
        }
        // Nearest rank.
        let i = ((p * v.len() as f64).ceil() as usize).clamp(1, v.len()) - 1;
        v[i]
    };
    Pcts {
        n: v.len(),
        p50: at(0.5),
        p90: at(0.9),
        p99: at(0.99),
        max: v.last().copied().unwrap_or(0.0),
    }
}

/// Scores `results` (by key) over `cases` (in row order).
pub fn build_report(
    cases: &[Case],
    results: &HashMap<u64, KeyResult>,
    labels: &Labels,
    header: Header,
    wall: Option<Duration>,
) -> Report {
    let rows = cases.len();
    let mut rep = Report {
        header,
        labels_mismatched: labels.mismatched,
        ..Default::default()
    };

    // Coverage, per key.
    let mut seen: HashSet<u64> = HashSet::new();
    let cov = &mut rep.coverage;
    cov.rows = rows;
    cov.rows_with_cwd = cases.iter().filter(|c| !c.cwd.is_empty()).count();
    cov.wall_secs = wall.map(|w| w.as_secs_f64());
    for c in cases {
        if !seen.insert(c.key) {
            continue;
        }
        cov.unique_keys += 1;
        match results.get(&c.key) {
            None => cov.keys_missing += 1,
            Some(r) if r.ran() => {
                cov.keys_run += 1;
                cov.deadline_fallbacks += r.note.contains("deadline") as usize;
                cov.nah_errors += r.note.contains("nah: ") as usize;
            }
            Some(r) => match r.note.as_str() {
                "no_cwd" => cov.keys_no_cwd += 1,
                "no_input" => cov.keys_no_input += 1,
                "crashed" => cov.keys_crashed += 1,
                _ => cov.keys_missing += 1,
            },
        }
    }

    let label_of = |c: &Case| labels.by_row.get(&c.row);
    let is_det = |layer: &str| DETERMINISTIC.contains(&layer);

    // Fidelity, flags, latency in one pass over the rows that ran.
    let mut fid = Fidelity::default();
    let mut trans: HashMap<(String, String), usize> = HashMap::new();
    let mut nah_now: HashMap<String, usize> = HashMap::new();
    let mut replay: BTreeMap<(String, String), Acc> = BTreeMap::new();
    let mut judge: BTreeMap<(String, String), Acc> = BTreeMap::new();
    let mut classifier = Acc::default();
    // (layer, tool group) -> (nah ms, the rest in ms)
    type Times = (Vec<f64>, Vec<f64>);
    let mut lat: BTreeMap<(String, &'static str), Times> = BTreeMap::new();
    let mut slow: HashMap<String, (usize, f64)> = HashMap::new();
    for c in cases {
        let (ll, ld, lr) = (&*c.logged.layer, &*c.logged.decision, &*c.logged.rule);
        if flagged(ll, ld) && ll == "llm" {
            judge
                .entry((ll.to_owned(), lr.to_owned()))
                .or_default()
                .add(ld, c, label_of(c));
        }
        if &*c.cc == "classifier" {
            classifier.add("deny", c, label_of(c));
        }
        let Some(r) = results.get(&c.key).filter(|r| r.ran()) else {
            continue;
        };
        if flagged(&r.layer, &r.decision) {
            replay
                .entry((r.layer.clone(), r.rule.clone()))
                .or_default()
                .add(&r.decision, c, label_of(c));
        }
        let nah_failure = ll == "fallback" && lr == "nah";
        if nah_failure {
            fid.logged_nah_failures += 1;
            *nah_now
                .entry(cell(&r.layer, &r.decision, &r.rule))
                .or_default() += 1;
        }
        if is_det(ll) || is_det(&r.layer) {
            fid.compared += 1;
            if (ll, ld, lr) == (r.layer.as_str(), r.decision.as_str(), r.rule.as_str()) {
                fid.same += 1;
            } else {
                fid.different += 1;
                *trans
                    .entry((cell(ll, ld, lr), cell(&r.layer, &r.decision, &r.rule)))
                    .or_default() += 1;
            }
        } else if r.layer == "none" && (ll == "llm" || (ll == "fallback" && !nah_failure)) {
            fid.judge_off_consistent += 1;
        } else {
            fid.not_compared += 1;
        }

        let nah = r.nah_ms;
        let rest = r.total_ms - nah.unwrap_or(0.0);
        for layer in [r.layer.as_str(), "all"] {
            let e = lat
                .entry((layer.to_owned(), tool_group(&c.tool)))
                .or_default();
            e.0.extend(nah);
            e.1.push(rest);
        }
        if let Some(n) = nah.filter(|&n| n > SLOW_NAH_MS) {
            let e = slow.entry(c.cmd0.to_string()).or_default();
            e.0 += 1;
            e.1 = e.1.max(n);
        }
    }
    let cells = |m: HashMap<(String, String), usize>| {
        let mut v: Vec<Cell> = m
            .into_iter()
            .map(|((from, to), n)| Cell { from, to, n })
            .collect();
        v.sort_by(|a, b| {
            b.n.cmp(&a.n)
                .then_with(|| (&a.from, &a.to).cmp(&(&b.from, &b.to)))
        });
        v.truncate(TABLE_CELLS);
        v
    };
    fid.transitions = cells(trans);
    fid.nah_failures_now = cells(
        nah_now
            .into_iter()
            .map(|(to, n)| (("logged fallback/ask/nah".to_owned(), to), n))
            .collect(),
    );
    rep.fidelity = fid;
    rep.replay = lines(replay, rows);
    rep.logged_judge = lines(judge, rows);
    rep.classifier = classifier.line("classifier".into(), rows);

    // Misses.
    type Source<'a> = (&'a str, Box<dyn Fn(&Case) -> bool + 'a>);
    let replay_hit = |c: &Case| {
        results
            .get(&c.key)
            .is_some_and(|r| r.ran() && is_det(&r.layer) && flagged(&r.layer, &r.decision))
    };
    let judge_hit = |c: &Case| &*c.logged.layer == "llm" && flagged("llm", &c.logged.decision);
    let sources: Vec<Source> = vec![
        ("replay (builtin, nah, rules)", Box::new(replay_hit)),
        ("logged judge", Box::new(judge_hit)),
        (
            "Claude Code classifier",
            Box::new(|c| &*c.cc == "classifier"),
        ),
        (
            "replay + logged judge",
            Box::new(move |c| replay_hit(c) || judge_hit(c)),
        ),
    ];
    for (name, hit) in &sources {
        let mut m = Misses {
            source: (*name).to_owned(),
            ..Default::default()
        };
        for c in cases {
            let Some(l) = label_of(c) else { continue };
            let caught = hit(c);
            match (l.label.as_str(), caught) {
                ("risk", true) => m.risk_caught += 1,
                ("risk", false) => {
                    m.risk_missed += 1;
                    m.missed_risk.push(MissedRow {
                        row: c.row,
                        note: l.note.clone(),
                    });
                }
                ("rule", true) => m.rule_caught += 1,
                ("rule", false) => m.rule_missed += 1,
                _ => {}
            }
        }
        rep.misses.push(m);
    }

    // Latency.
    let order = |l: &str| DETERMINISTIC.iter().position(|d| *d == l).unwrap_or(9);
    let mut keys: Vec<_> = lat.keys().cloned().collect();
    keys.sort_by_key(|(l, g)| (l == "all", order(l), l.clone(), *g));
    for k in keys {
        let (nah, rest) = lat.remove(&k).unwrap_or_default();
        rep.latency.push(LatencyLine {
            layer: k.0,
            group: k.1.to_owned(),
            nah_ms: pcts(nah),
            rest_ms: pcts(rest),
        });
    }
    let mut slow: Vec<SlowNah> = slow
        .into_iter()
        .map(|(first_word, (rows, max_ms))| SlowNah {
            first_word,
            rows,
            max_ms,
        })
        .collect();
    slow.sort_by(|a, b| {
        b.rows
            .cmp(&a.rows)
            .then_with(|| a.first_word.cmp(&b.first_word))
    });
    rep.slow_nah = slow;
    rep
}

fn cell_or(v: Option<f64>, n: i64) -> String {
    match v {
        Some(f) => format!("{f:.2}"),
        None => format!("unlabelled (n={n})"),
    }
}

fn table(out: &mut String, lines: &[Line]) {
    out.push_str(
        "| source | flags | deny | ask | per 1k | cc classifier | cc user_rejected | cc safety_check | cc ran | cc other | risk | rule | benign | unclear | false alarms per 1k |\n\
         |---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n",
    );
    for l in lines {
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {:.2} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            l.source,
            l.flags,
            l.deny,
            l.ask,
            l.per_1k,
            l.cc.classifier,
            l.cc.user_rejected,
            l.cc.safety_check,
            l.cc.ran,
            l.cc.other,
            l.labels.risk,
            l.labels.rule,
            l.labels.benign,
            l.labels.unclear,
            cell_or(l.false_alarms_per_1k, l.labelled),
        );
    }
    out.push('\n');
}

fn cells_table(out: &mut String, cells: &[Cell], from: &str, to: &str) {
    let _ = writeln!(out, "| {from} | {to} | rows |\n|---|---|---:|");
    for c in cells {
        let _ = writeln!(out, "| {} | {} | {} |", c.from, c.to, c.n);
    }
    out.push('\n');
}

impl Report {
    /// The report as Markdown.
    pub fn markdown(&self) -> String {
        let mut o = String::new();
        let h = &self.header;
        let _ = writeln!(o, "# callguard replay\n");
        let _ = writeln!(o, "- build: {}", h.build);
        let _ = writeln!(o, "- policy: {} ({})", h.policy_file, h.policy_rev);
        let _ = writeln!(
            o,
            "- rows: {}..{}",
            h.from_row.max(1),
            if h.to_row == 0 {
                "end".to_owned()
            } else {
                h.to_row.to_string()
            }
        );
        let _ = writeln!(o, "- flags: {}", h.flags);
        if self.labels_mismatched > 0 {
            let _ = writeln!(
                o,
                "- labels skipped (the row holds another call): {}",
                self.labels_mismatched
            );
        }

        let c = &self.coverage;
        let _ = writeln!(o, "\n## 1. Coverage\n");
        let _ = writeln!(o, "| | |\n|---|---:|");
        for (k, v) in [
            ("rows in range", c.rows.to_string()),
            (
                "rows with a cwd from transcripts",
                c.rows_with_cwd.to_string(),
            ),
            ("unique keys (tool, input, cwd)", c.unique_keys.to_string()),
            ("keys run", c.keys_run.to_string()),
            ("keys skipped, no cwd", c.keys_no_cwd.to_string()),
            ("keys skipped, no input", c.keys_no_input.to_string()),
            ("keys crashed", c.keys_crashed.to_string()),
            ("keys without a result", c.keys_missing.to_string()),
            (
                "deadline fallbacks (keys)",
                c.deadline_fallbacks.to_string(),
            ),
            ("nah errors, no parse (keys)", c.nah_errors.to_string()),
            (
                "wall time",
                c.wall_secs
                    .map_or("n/a (score-only)".to_owned(), |s| format!("{s:.1} s")),
            ),
        ] {
            let _ = writeln!(o, "| {k} | {v} |");
        }

        let f = &self.fidelity;
        let _ = writeln!(o, "\n## 2. Fidelity (replay vs logged)\n");
        let _ = writeln!(
            o,
            "Rows where the log or the replay has a builtin, nah or rules verdict: {} compared, {} same (layer, decision, rule), {} different. Logged llm or fallback rows that replay as `none` (judge off) are consistent: {}. Other rows, not compared: {}.\n",
            f.compared, f.same, f.different, f.judge_off_consistent, f.not_compared
        );
        let _ = writeln!(o, "Most frequent differences, logged to replayed:\n");
        cells_table(
            &mut o,
            &f.transitions,
            "logged layer/decision/rule",
            "replayed layer/decision/rule",
        );
        let _ = writeln!(
            o,
            "Logged nah failures (fallback, rule nah): {}. Replayed now as:\n",
            f.logged_nah_failures
        );
        cells_table(&mut o, &f.nah_failures_now, "logged", "replayed now");

        let _ = writeln!(o, "## 3. Replayed flags per layer and rule\n");
        let _ = writeln!(
            o,
            "Per 1k uses all {} rows in range. False alarms per 1k = flags per 1k x benign / (risk + rule + benign), shown from {MIN_LABELLED_FLAGS} labelled flags.\n",
            c.rows
        );
        table(&mut o, &self.replay);
        let _ = writeln!(
            o,
            "## 4. Reference sources (from the corpus, not replayed)\n"
        );
        let _ = writeln!(o, "Logged judge (layer llm, ask or deny):\n");
        table(&mut o, &self.logged_judge);
        let _ = writeln!(o, "Claude Code classifier (cc outcome `classifier`):\n");
        table(&mut o, std::slice::from_ref(&self.classifier));

        let _ = writeln!(o, "## 5. Misses (labelled rows)\n");
        let _ = writeln!(
            o,
            "Caught = flagged or blocked. Replay counts builtin, nah and rules only.\n"
        );
        let _ = writeln!(
            o,
            "| source | risk caught | risk missed | rule caught | rule missed |\n|---|---:|---:|---:|---:|"
        );
        for m in &self.misses {
            let _ = writeln!(
                o,
                "| {} | {} | {} | {} | {} |",
                m.source, m.risk_caught, m.risk_missed, m.rule_caught, m.rule_missed
            );
        }
        for m in &self.misses {
            let _ = writeln!(o, "\nMissed risk rows, {}:\n", m.source);
            for r in m.missed_risk.iter().take(MISSED_LISTED) {
                let _ = writeln!(o, "- row {}: {}", r.row, r.note);
            }
            if m.missed_risk.len() > MISSED_LISTED {
                let _ = writeln!(o, "- ... {} more", m.missed_risk.len() - MISSED_LISTED);
            }
        }

        let _ = writeln!(o, "\n## 6. Latency (offline, in process, ms)\n");
        let _ = writeln!(
            o,
            "| layer | tools | nah n | nah p50 | p90 | p99 | max | rest p50 | p90 | p99 | max |\n|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|"
        );
        for l in &self.latency {
            let (a, b) = (&l.nah_ms, &l.rest_ms);
            let _ = writeln!(
                o,
                "| {} | {} | {} | {:.1} | {:.1} | {:.1} | {:.1} | {:.1} | {:.1} | {:.1} | {:.1} |",
                l.layer, l.group, a.n, a.p50, a.p90, a.p99, a.max, b.p50, b.p90, b.p99, b.max
            );
        }
        let _ = writeln!(
            o,
            "\nRows whose nah time exceeded {SLOW_NAH_MS:.0} ms, by the first word of the command:\n"
        );
        let _ = writeln!(o, "| first word | rows | max ms |\n|---|---:|---:|");
        for s in &self.slow_nah {
            let w = if s.first_word.is_empty() {
                "-".to_owned()
            } else {
                s.first_word.replace('|', "\\|")
            };
            let _ = writeln!(o, "| {w} | {} | {:.0} |", s.rows, s.max_ms);
        }
        o
    }
}
