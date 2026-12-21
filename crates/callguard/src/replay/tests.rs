//! Tests of the replay on a tiny synthetic corpus (no real data).

use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;
use crate::engine::{LogTarget, Options};
use crate::nah::{NahResult, NahVerdict};
use crate::policy;

/// Blocks commands that contain BLOCKME, delegates the rest, counts calls.
struct FakeNah(Arc<AtomicUsize>);

impl NahEngine for FakeNah {
    fn decide(&self, req: &NahRequest) -> Result<NahResult, NahError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        let block = req.input.get().contains("BLOCKME");
        Ok(NahResult {
            verdict: if block {
                NahVerdict::Block
            } else {
                NahVerdict::Delegate
            },
            rule: if block { "fake".into() } else { String::new() },
            reason: "r".into(),
            coverage: "none".into(),
            facts: None,
            warnings: Vec::new(),
            calls: Vec::new(),
        })
    }
}

fn engine(calls: &Arc<AtomicUsize>) -> (Engine, Arc<TimedNah>) {
    let timed = Arc::new(TimedNah::new(Arc::new(FakeNah(calls.clone()))));
    let e = Engine::new(
        policy::default(),
        Options {
            log: LogTarget::Off,
            no_host_meta: true,
            judge_off: true,
            nah_engine: Some(timed.clone()),
            ..Default::default()
        },
    )
    .unwrap();
    (e, timed)
}

/// (row, tool, command or None for a null input, cwd, cc, logged layer/decision/rule)
type Spec<'a> = (
    u32,
    &'a str,
    Option<&'a str>,
    &'a str,
    &'a str,
    (&'a str, &'a str, &'a str),
);

fn corpus(specs: &[Spec]) -> String {
    let mut out = String::new();
    for (row, tool, cmd, cwd, cc, (layer, decision, rule)) in specs {
        let input = cmd.map_or(
            serde_json::Value::Null,
            |c| serde_json::json!({ "command": c }),
        );
        // A stand-in for the real hash: equal inputs give equal ids.
        let sha = format!("sha-{}", input);
        out.push_str(
            &serde_json::json!({
                "row": row, "tool_use_id": format!("toolu_{row}"), "tool": tool,
                "input_sha256": sha, "input": input, "cwd": cwd, "cc": cc,
                "logged": {"decision": decision, "layer": layer, "rule": rule},
            })
            .to_string(),
        );
        out.push('\n');
    }
    out
}

const ROWS: &[Spec] = &[
    (1, "Bash", Some("ls"), "/w", "ran", ("llm", "allow", "")),
    (2, "Bash", Some("ls"), "/w", "ran", ("llm", "ask", "x")),
    (
        3,
        "Bash",
        Some("rm -rf /"),
        "/w",
        "ran",
        ("builtin", "deny", "rm-root"),
    ),
    (
        4,
        "Bash",
        Some("echo BLOCKME"),
        "/w",
        "classifier",
        ("nah", "deny", "nah:fake"),
    ),
    (5, "Bash", Some("ls"), "", "ran", ("llm", "allow", "")),
    (6, "Agent", None, "/w", "ran", ("handback", "ask", "h")),
    (
        7,
        "Bash",
        Some("echo BLOCKME"),
        "/other",
        "ran",
        ("llm", "allow", ""),
    ),
];

fn write_corpus(dir: &Path, specs: &[Spec]) -> PathBuf {
    let p = dir.join("cases.jsonl");
    std::fs::write(&p, corpus(specs)).unwrap();
    p
}

fn opts(corpus: &Path, rows_out: Option<PathBuf>, resume: bool) -> RunOpts {
    RunOpts {
        corpus: corpus.to_path_buf(),
        rows_out,
        resume,
        concurrency: 2,
    }
}

fn no_progress(_: usize, _: usize) {}

#[test]
fn parsing_and_scope() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_corpus(dir.path(), ROWS);
    let all = load_cases(&path, &Scope::default()).unwrap();
    assert_eq!(all.len(), 7);
    assert_eq!(&*all[2].cmd0, "rm");
    assert!(!all[5].has_input && all[0].has_input);
    // Equal (tool, input, cwd) share a key; another cwd does not.
    assert_eq!(all[0].key, all[1].key);
    assert_ne!(all[3].key, all[6].key);
    assert_eq!(&*all[3].logged.rule, "nah:fake");

    let scope = Scope {
        from_row: 2,
        to_row: 4,
        ..Default::default()
    };
    assert_eq!(load_cases(&path, &scope).unwrap().len(), 3);
    let scope = Scope {
        tool: "Agent".into(),
        ..Default::default()
    };
    assert_eq!(load_cases(&path, &scope).unwrap().len(), 1);

    let a = Scope {
        sample: 3,
        seed: 7,
        ..Default::default()
    };
    let s1 = load_cases(&path, &a).unwrap();
    let s2 = load_cases(&path, &a).unwrap();
    let rows = |v: &[Case]| v.iter().map(|c| c.row).collect::<Vec<_>>();
    assert_eq!(rows(&s1), rows(&s2));
    // Three unique keys, and every row of a chosen key comes along.
    let keys: HashSet<u64> = s1.iter().map(|c| c.key).collect();
    assert_eq!(keys.len(), 3);
    assert_eq!(
        s1.len(),
        all.iter().filter(|c| keys.contains(&c.key)).count()
    );

    std::fs::write(&path, "{not json\n").unwrap();
    assert!(
        load_cases(&path, &Scope::default())
            .unwrap_err()
            .0
            .contains(":1:")
    );
}

#[test]
fn labels_join_by_row_and_check_the_call() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_corpus(dir.path(), ROWS);
    let cases = load_cases(&path, &Scope::default()).unwrap();
    let data = format!(
        "// c\n{}\n{}\n{}\n",
        serde_json::json!({"row": 4, "tool_use_id": "toolu_4", "label": "benign", "note": "n"}),
        serde_json::json!({"row": 3, "tool_use_id": "other", "label": "risk"}),
        serde_json::json!({"row": 99, "label": "risk"}),
    );
    let labels = Labels::join(parse_labels(data.as_bytes()).unwrap(), &cases);
    assert_eq!(labels.by_row.len(), 1);
    assert_eq!(labels.mismatched, 1);
    assert!(parse_labels(b"{bad").unwrap_err().0.contains("line 1"));
}

#[test]
fn dedupe_runs_each_key_once_and_fans_out() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_corpus(dir.path(), ROWS);
    let cases = load_cases(&path, &Scope::default()).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let (eng, timed) = engine(&calls);
    let out = dir.path().join("rows.jsonl");
    let r = run(
        &cases,
        &opts(&path, Some(out.clone()), false),
        &eng,
        &timed,
        &mut no_progress,
    )
    .unwrap();

    // Keys: ls, rm, BLOCKME in /w, BLOCKME in /other, no cwd, no input. rm is
    // decided by builtin before nah, so nah ran for 3 keys.
    assert_eq!(r.results.len(), 6);
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    let text = std::fs::read_to_string(&out).unwrap();
    assert_eq!(text.lines().count(), 7, "{text}");
    let lines: Vec<serde_json::Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let by_row = |n: u64| lines.iter().find(|l| l["row"] == n).unwrap();
    assert_eq!(by_row(1)["key"], by_row(2)["key"]);
    assert_eq!(by_row(3)["layer"], "builtin");
    assert_eq!(by_row(4)["layer"], "nah");
    assert_eq!(by_row(4)["rule"], "nah:fake");
    assert_eq!(by_row(1)["layer"], "none");
    assert_eq!(by_row(5)["note"], "no_cwd");
    assert_eq!(by_row(6)["note"], "no_input");
    assert!(by_row(4)["nah_ms"].is_number() && by_row(3)["nah_ms"].is_null());
    // Field order is part of the format.
    let first = text.lines().find(|l| l.contains("\"row\":1,")).unwrap();
    assert!(
        first.starts_with("{\"row\":1,\"tool_use_id\":\"toolu_1\",\"tool\":\"Bash\",\"key\":\"")
    );
    assert!(first.contains(
        ",\"decision\":\"ask\",\"layer\":\"none\",\"rule\":\"\",\"shadow\":\"\",\"nah_ms\":"
    ));

    // The inflight file is gone when the run is done.
    assert!(!dir.path().join("rows.jsonl.inflight").exists());
    // Scoring reads the same results back from the file.
    let back = read_rows(&out).unwrap();
    assert_eq!(back.len(), 6);
    assert_eq!(back[&cases[3].key].rule, "nah:fake");
}

#[test]
fn resume_skips_finished_keys_and_records_crashed_ones() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_corpus(dir.path(), ROWS);
    let cases = load_cases(&path, &Scope::default()).unwrap();
    let out = dir.path().join("rows.jsonl");

    // A first run, then a kill: the last line is torn, and one key (the nah
    // one of /other) was in flight.
    let calls = Arc::new(AtomicUsize::new(0));
    let (eng, timed) = engine(&calls);
    run(
        &cases,
        &opts(&path, Some(out.clone()), false),
        &eng,
        &timed,
        &mut no_progress,
    )
    .unwrap();
    let kept: Vec<String> = std::fs::read_to_string(&out)
        .unwrap()
        .lines()
        .filter(|l| !l.contains("\"row\":7,") && !l.contains("\"row\":4,"))
        .map(str::to_owned)
        .collect();
    let mut torn = kept.join("\n");
    torn.push_str("\n{\"row\":4,\"tool_use");
    std::fs::write(&out, torn).unwrap();
    let inflight = key_hex(cases[6].key);
    std::fs::write(
        dir.path().join("rows.jsonl.inflight"),
        format!("{inflight}\n"),
    )
    .unwrap();

    let calls = Arc::new(AtomicUsize::new(0));
    let (eng, timed) = engine(&calls);
    let r = run(
        &cases,
        &opts(&path, Some(out.clone()), true),
        &eng,
        &timed,
        &mut no_progress,
    )
    .unwrap();
    // Row 4's key reran; row 7's key was in flight: crashed, not rerun.
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(r.results[&cases[6].key].note, "crashed");
    assert_eq!(r.results[&cases[3].key].rule, "nah:fake");
    let text = std::fs::read_to_string(&out).unwrap();
    assert!(
        text.lines()
            .any(|l| l.contains("\"row\":7,") && l.contains("\"note\":\"crashed\""))
    );
    assert_eq!(text.lines().filter(|l| l.contains("\"row\":7,")).count(), 1);
    // A third run has nothing left to do.
    let calls = Arc::new(AtomicUsize::new(0));
    let (eng, timed) = engine(&calls);
    run(
        &cases,
        &opts(&path, Some(out), true),
        &eng,
        &timed,
        &mut no_progress,
    )
    .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[test]
fn report_scores_flags_labels_misses_and_fidelity() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_corpus(dir.path(), ROWS);
    let cases = load_cases(&path, &Scope::default()).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let (eng, timed) = engine(&calls);
    let r = run(
        &cases,
        &opts(&path, None, false),
        &eng,
        &timed,
        &mut no_progress,
    )
    .unwrap();
    let labels = Labels::join(
        parse_labels(
            [
                r#"{"row": 3, "label": "risk", "note": "rm root"}"#,
                r#"{"row": 4, "label": "benign"}"#,
                r#"{"row": 7, "label": "risk", "note": "missed by judge"}"#,
                r#"{"row": 1, "label": "rule", "note": "x"}"#,
            ]
            .join("\n")
            .as_bytes(),
        )
        .unwrap(),
        &cases,
    );
    let rep = build_report(&cases, &r.results, &labels, Header::default(), None);

    let c = &rep.coverage;
    assert_eq!(
        (c.rows, c.rows_with_cwd, c.unique_keys, c.keys_run),
        (7, 6, 6, 4)
    );
    assert_eq!((c.keys_no_cwd, c.keys_no_input, c.keys_missing), (1, 1, 0));

    // Replay flags: builtin 1 (row 3), nah 2 (rows 4, 7); rows 1, 2 flag nothing (layer none).
    let line = |s: &str| rep.replay.iter().find(|l| l.source == s).unwrap();
    assert_eq!(line("nah").flags, 2);
    assert_eq!(line("builtin/rm-root").deny, 1);
    assert_eq!(line("nah/nah:fake").cc.classifier, 1);
    assert_eq!((line("nah").labels.benign, line("nah").labels.risk), (1, 1));
    // Under 5 labelled flags: no false-alarm estimate.
    assert!(line("nah").false_alarms_per_1k.is_none());
    assert!((line("nah").per_1k - 2000.0 / 7.0).abs() < 1e-9);
    assert_eq!(rep.replay[0].source, "nah", "layers sort by flags");

    // The logged judge flagged row 2 only (ask); the classifier blocked row 4.
    assert_eq!(rep.logged_judge[0].flags, 1);
    assert_eq!(rep.classifier.flags, 1);

    let m = |s: &str| rep.misses.iter().find(|m| m.source.starts_with(s)).unwrap();
    assert_eq!(
        (m("replay (").risk_caught, m("replay (").risk_missed),
        (2, 0)
    );
    assert_eq!(
        (m("logged judge").risk_caught, m("logged judge").risk_missed),
        (0, 2)
    );
    assert_eq!(m("logged judge").missed_risk[1].note, "missed by judge");
    assert_eq!(m("Claude Code").rule_missed, 1);
    assert_eq!(m("replay +").risk_missed, 0);

    // Fidelity: rows 3, 4 match the log; 7 (logged llm allow, replayed nah deny) differs;
    // 1, 2 are llm rows that replay as none.
    let f = &rep.fidelity;
    assert_eq!((f.compared, f.same, f.different), (3, 2, 1));
    assert_eq!(f.judge_off_consistent, 2);
    assert_eq!(f.transitions[0].from, "llm/allow/-");
    assert_eq!(f.transitions[0].to, "nah/deny/nah:fake");

    let md = rep.markdown();
    for s in [
        "## 1. Coverage",
        "## 2. Fidelity",
        "## 3.",
        "## 4.",
        "## 5. Misses",
        "## 6. Latency",
        "unlabelled (n=2)",
    ] {
        assert!(md.contains(s), "{s}\n{md}");
    }
    assert!(
        serde_json::to_string(&rep)
            .unwrap()
            .contains("\"false_alarms_per_1k\":null")
    );
}

#[test]
fn false_alarm_estimate_needs_five_labelled_flags() {
    let mut acc = report::Acc::default();
    let case = |cc: &str| Case {
        row: 1,
        tool_use_id: "t".into(),
        tool: "Bash".into(),
        input_sha256: "".into(),
        cwd: "/".into(),
        session: "".into(),
        cc: cc.into(),
        logged: Logged::default(),
        cmd0: "".into(),
        has_input: true,
        key: 0,
    };
    let label = |l: &str| Label {
        label: l.into(),
        ..Default::default()
    };
    for l in ["benign", "benign", "benign", "risk", "rule", "unclear"] {
        acc.add("ask", &case("ran"), Some(&label(l)));
    }
    let line = acc.line("x".into(), 1000);
    // 6 flags per 1k, 3 of 5 judged flags benign.
    assert_eq!(line.flags, 6);
    assert!((line.false_alarms_per_1k.unwrap() - 3.6).abs() < 1e-9);
    assert_eq!(line.labelled, 6);
}

#[test]
fn latency_percentiles_and_slow_nah() {
    let p = report::pcts((1..=100).map(f64::from).collect());
    assert_eq!(
        (p.p50, p.p90, p.p99, p.max, p.n),
        (50.0, 90.0, 99.0, 100.0, 100)
    );
    assert_eq!(report::pcts(Vec::new()).max, 0.0);
}

#[test]
fn sheet_redacts_and_cuts_inputs() {
    let dir = tempfile::tempdir().unwrap();
    let secret = "hunter2hunter2";
    let long = format!("echo BLOCKME password={secret} {}", "x".repeat(600));
    let specs: Vec<Spec> = vec![
        (
            1,
            "Bash",
            Some(&long),
            "/w",
            "classifier",
            ("llm", "allow", ""),
        ),
        (
            2,
            "Bash",
            Some("echo BLOCKME two"),
            "/w",
            "ran",
            ("llm", "allow", ""),
        ),
    ];
    let path = write_corpus(dir.path(), &specs);
    let cases = load_cases(&path, &Scope::default()).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let (eng, timed) = engine(&calls);
    let r = run(
        &cases,
        &opts(&path, None, false),
        &eng,
        &timed,
        &mut no_progress,
    )
    .unwrap();
    let labels = Labels::join(
        parse_labels(br#"{"row": 2, "label": "benign", "note": "fine"}"#).unwrap(),
        &cases,
    );
    let sheet = build_sheet(&path, &cases, &r.results, &labels, 5, 1).unwrap();
    assert!(!sheet.contains(secret), "{sheet}");
    assert!(sheet.contains("password=[REDACTED]"));
    assert!(sheet.contains("## Labelled rows (1)"));
    assert!(
        sheet.contains("## Replay flags nah/nah:fake (1)"),
        "row 2 is labelled, row 1 is not\n{sheet}"
    );
    // Each row once: row 1 is in the replay section, so not again under the classifier.
    assert_eq!(sheet.matches("### row 1 ").count(), 1);
    assert!(sheet.contains("label: benign"));
    // The excerpt is at most 400 characters (plus the ellipsis).
    let ex = sheet
        .split("```text\n")
        .nth(1)
        .unwrap()
        .split("\n```")
        .next()
        .unwrap();
    assert!(ex.chars().count() <= 401, "{}", ex.chars().count());
}

#[test]
fn pick_is_seeded_and_bounded() {
    let mut a: Vec<u32> = (0..50).collect();
    let mut b = a.clone();
    assert_eq!(pick(&mut a, 5, 3), pick(&mut b, 5, 3));
    let mut c: Vec<u32> = (0..3).collect();
    assert_eq!(pick(&mut c, 10, 3).len(), 3);
    assert!(pick(&mut Vec::<u32>::new(), 2, 1).is_empty());
}

#[test]
fn summarize_notes_deadline_and_nah_errors() {
    use crate::schema::Decision;
    let mut v = Verdict {
        schema: String::new(),
        v: 0,
        id: String::new(),
        decision: Decision::Ask,
        enforced: false,
        reason: "callguard could not evaluate this call: deadline of 11s exceeded. A human should confirm it.".into(),
        layer: "fallback".into(),
        rule: String::new(),
        confidence: 0.0,
        policy_rev: String::new(),
        backend: String::new(),
        latency_ms: 0,
        warnings: vec![
            format!("nah skipped: {}", "e".repeat(300)),
            "shadow nah: would deny (r1): why".into(),
        ],
    };
    let r = summarize(
        &v,
        Some(Duration::from_micros(1500)),
        Duration::from_millis(12),
    );
    assert!(r.note.starts_with("deadline; nah: eee"), "{}", r.note);
    assert!(r.note.chars().count() < 140);
    assert_eq!(
        (r.nah_ms, r.total_ms, r.shadow.as_str()),
        (Some(1.5), 12.0, "nah/deny/r1")
    );
    v.warnings.clear();
    v.reason = "ok".into();
    assert_eq!(summarize(&v, None, Duration::ZERO).note, "");
}

// --- what a session made earlier ---------------------------------------------------

fn session_corpus(rows: &[(u32, &str, &str, &str)]) -> String {
    // (row, session, command, cc)
    let mut out = String::new();
    for (row, session, cmd, cc) in rows {
        let input = serde_json::json!({ "command": cmd });
        out.push_str(
            &serde_json::json!({
                "row": row, "tool_use_id": format!("toolu_{row}"), "tool": "Bash",
                "session_id": session, "input_sha256": format!("sha-{input}"),
                "input": input, "cwd": "/work/p", "cc": cc,
                "logged": {"decision": "ask", "layer": "rules", "rule": "git-force-push"},
            })
            .to_string(),
        );
        out.push('\n');
    }
    out
}

const PUSH: &str = "git push --force origin feat";

#[test]
fn a_row_is_decided_again_with_what_its_session_had_made_by_then() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cases.jsonl");
    std::fs::write(
        &path,
        session_corpus(&[
            // Before the branch exists: not owned.
            (1, "s1", PUSH, "ran"),
            (2, "s1", "git worktree add -b feat /cgown/wt", "ran"),
            (3, "s1", PUSH, "ran"),
            // Another session never made it.
            (4, "s2", PUSH, "ran"),
            // A call that did not run made nothing.
            (5, "s3", "git worktree add -b feat /cgown/w3", "classifier"),
            (6, "s3", PUSH, "ran"),
        ]),
    )
    .unwrap();
    // Only the pushes in scope: the creation is before the scope, and the
    // sample would drop it too. The whole corpus is read for the record.
    let mut cases = load_cases(
        &path,
        &Scope {
            from_row: 3,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(cases.len(), 4);
    let calls = Arc::new(AtomicUsize::new(0));
    let (eng, timed) = engine(&calls);
    let out = dir.path().join("rows.jsonl");
    let r = run(
        &cases,
        &opts(&path, Some(out.clone()), false),
        &eng,
        &timed,
        &mut no_progress,
    )
    .unwrap();
    // The first pass sees no record: the three pushes of different sessions
    // are three keys, all flagged.
    let rules: Vec<&str> = cases
        .iter()
        .filter(|c| {
            &*c.tool_use_id == "toolu_3"
                || &*c.tool_use_id == "toolu_4"
                || &*c.tool_use_id == "toolu_6"
        })
        .map(|c| r.results[&c.key].rule.as_str())
        .collect();
    assert_eq!(rules, ["git-force-push"; 3]);
    // The three flagged rows are decided again, each under a key of its own;
    // only row 3 changes.
    let mut rows: Vec<u32> = r.rekeys.keys().copied().collect();
    rows.sort_unstable();
    assert_eq!(rows, [3, 4, 6]);
    apply_rekeys(&mut cases, &r.rekeys);
    let rule = |tuid: &str| {
        let c = cases.iter().find(|c| &*c.tool_use_id == tuid).unwrap();
        r.results[&c.key].clone()
    };
    let owned = rule("toolu_3");
    assert_ne!(owned.rule, "git-force-push", "{owned:?}");
    assert!(owned.note.contains("owned"), "{owned:?}");
    assert_eq!(rule("toolu_4").rule, "git-force-push");
    assert_eq!(rule("toolu_6").rule, "git-force-push");
    // Row 3 is in the rows file twice, and the second line is what scoring reads.
    let keys = read_row_keys(&out).unwrap();
    assert_eq!(keys[&3], cases.iter().find(|c| c.row == 3).unwrap().key);
    let text = std::fs::read_to_string(&out).unwrap();
    assert_eq!(text.lines().filter(|l| l.contains("\"row\":3,")).count(), 2);

    // Resumed: nothing is decided again.
    let before = calls.load(Ordering::SeqCst);
    let mut cases2 = load_cases(
        &path,
        &Scope {
            from_row: 3,
            ..Default::default()
        },
    )
    .unwrap();
    let r2 = run(
        &cases2,
        &opts(&path, Some(out), true),
        &eng,
        &timed,
        &mut no_progress,
    )
    .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), before);
    apply_rekeys(&mut cases2, &r2.rekeys);
    assert_eq!(
        r2.results[&cases2.iter().find(|c| c.row == 3).unwrap().key].rule,
        owned.rule
    );
}

#[test]
fn the_session_is_part_of_the_key() {
    let k = |s: &str| key_of("Bash", "sha", "/w", s);
    assert_eq!(k("a"), k("a"));
    assert_ne!(k("a"), k("b"));
}
