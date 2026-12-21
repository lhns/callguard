//! `callguard replay`: runs the deterministic layers over a corpus of logged
//! calls and scores them (design section 11, docs/eval/replay.md). It never
//! calls a judge or the network. Exits 0 when it ran, 1 on setup errors.

use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use callguard::engine::{self, Engine, LogTarget};
use callguard::json_text;
use callguard::policy::UserConfig;
use callguard::replay::{self, Header, Labels, RunOpts, Scope, TimedNah};

use crate::flags::{self, FlagError, Kind, spec};

const USAGE: &str = "usage: callguard replay --cases FILE [flags]

Replays the deterministic layers (builtin, nah, rules) over logged calls, with
the judge off, and scores them against labels and Claude Code's own outcome.

Flags:
  --cases FILE       corpus made by evals/replay/prepare.py (required)
  --policy FILE      system policy file, as the hook is given it
  --labels FILE      labels JSONL (repeatable)
  --from-row N       first row (default 1)
  --to-row N         last row (default: the end)
  --sample N         a random subset of N unique keys (tool, input, cwd, session)
  --seed S           seed of --sample and --sheet (default 1)
  --tool NAME        only this tool
  --concurrency N    parallel decisions (default 2)
  --rows-out FILE    per-row results, JSONL, appended as keys finish
  --resume           continue a --rows-out file; keys left in flight by a crash
                     (FILE.inflight) are recorded as crashed and skipped
  --score-only       build the report from --rows-out and --cases, run nothing
  --report FILE      write the report as Markdown
  --json             print the report as JSON (else Markdown, unless --report)
  --sheet FILE       write a labelling sheet (Markdown)
  --sheet-n K        unlabelled rows per flagging rule, and classifier blocks,
                     in the sheet (default 10)
";

pub fn run(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> i32 {
    let f = match flags::parse(
        &[
            spec("cases", Kind::Str),
            spec("policy", Kind::Str),
            spec("labels", Kind::List),
            spec("from-row", Kind::Int),
            spec("to-row", Kind::Int),
            spec("sample", Kind::Int),
            spec("seed", Kind::Int),
            spec("tool", Kind::Str),
            spec("concurrency", Kind::Int),
            spec("rows-out", Kind::Str),
            spec("resume", Kind::Bool),
            spec("score-only", Kind::Bool),
            spec("report", Kind::Str),
            spec("json", Kind::Bool),
            spec("sheet", Kind::Str),
            spec("sheet-n", Kind::Int),
        ],
        args,
    ) {
        Ok(f) => f,
        Err(FlagError::Help) => {
            let _ = stderr.write_all(USAGE.as_bytes());
            return 0;
        }
        Err(FlagError::Bad(m)) => {
            let _ = writeln!(stderr, "{m}");
            let _ = stderr.write_all(USAGE.as_bytes());
            return 64;
        }
    };
    let bad = |stderr: &mut dyn Write, msg: &str| {
        let _ = writeln!(stderr, "callguard replay: {msg}");
        64
    };
    let Some(cases_path) = f.opt_str("cases") else {
        return bad(stderr, "--cases is required");
    };
    let rows_out = f.opt_str("rows-out").map(PathBuf::from);
    let score_only = f.bool("score-only");
    if score_only && rows_out.is_none() {
        return bad(stderr, "--score-only needs --rows-out");
    }
    if f.bool("resume") && rows_out.is_none() {
        return bad(stderr, "--resume needs --rows-out");
    }
    let nonneg = |name: &str| u32::try_from(f.int(name, 0)).ok();
    let (Some(from_row), Some(to_row)) = (nonneg("from-row"), nonneg("to-row")) else {
        return bad(
            stderr,
            "--from-row and --to-row must be row numbers, 0 or more",
        );
    };
    let (Ok(sample), Ok(concurrency), Ok(sheet_n)) = (
        usize::try_from(f.int("sample", 0)),
        usize::try_from(f.int("concurrency", 2)),
        usize::try_from(f.int("sheet-n", 10)),
    ) else {
        return bad(
            stderr,
            "--sample, --concurrency and --sheet-n must be 0 or more",
        );
    };
    let fail = |stderr: &mut dyn Write, msg: String| {
        let _ = writeln!(stderr, "callguard replay: {msg}");
        1
    };

    let scope = Scope {
        from_row,
        to_row,
        tool: f.str("tool"),
        sample,
        seed: f.int("seed", 1) as u64,
    };
    let corpus = PathBuf::from(&cases_path);
    let mut cases = match replay::load_cases(&corpus, &scope) {
        Ok(c) => c,
        Err(e) => return fail(stderr, e.to_string()),
    };
    let mut label_rows = Vec::new();
    for p in f.list("labels") {
        match std::fs::read(&p)
            .map_err(|e| format!("{p}: {e}"))
            .and_then(|d| replay::parse_labels(&d).map_err(|e| format!("{p}: {e}")))
        {
            Ok(mut l) => label_rows.append(&mut l),
            Err(e) => return fail(stderr, e),
        }
    }
    let labels = Labels::join(label_rows, &cases);
    let _ = writeln!(stderr, "{} rows in scope", cases.len());

    let (results, wall, policy_rev) = if score_only {
        let path = rows_out.as_ref().expect("checked above");
        match replay::read_rows(path).and_then(|r| Ok((r, replay::read_row_keys(path)?))) {
            Ok((r, keys)) => {
                replay::apply_rekeys(&mut cases, &keys);
                (r, None, "n/a (score-only)".to_owned())
            }
            Err(e) => return fail(stderr, e.to_string()),
        }
    } else {
        // nah runs in this process, timed; nothing here can reach the network.
        let timed = Arc::new(TimedNah::new(Arc::new(callguard_nah::RealEngine)));
        let eng = match Engine::load(engine::LoadOptions {
            system_policy: f.opt_str("policy"),
            user_config_dir: UserConfig::None,
            options: engine::Options {
                log: LogTarget::Off,
                no_host_meta: true,
                judge_off: true,
                nah_engine: Some(timed.clone()),
                ..Default::default()
            },
            ..Default::default()
        }) {
            Ok(e) => e,
            Err(e) => return fail(stderr, format!("loading policy: {e}")),
        };
        let opts = RunOpts {
            corpus: corpus.clone(),
            rows_out: rows_out.clone(),
            resume: f.bool("resume"),
            concurrency,
        };
        let t = Instant::now();
        let mut last = 0;
        let mut progress = |done: usize, total: usize| {
            if done / 1000 > last {
                last = done / 1000;
                let rate = done as f64 / t.elapsed().as_secs_f64().max(1e-9);
                let _ = writeln!(stderr, "{done}/{total} keys ({rate:.0} keys/s)");
            }
        };
        match replay::run(&cases, &opts, &eng, &timed, &mut progress) {
            Ok(o) => {
                replay::apply_rekeys(&mut cases, &o.rekeys);
                if !o.rekeys.is_empty() {
                    let _ = writeln!(
                        stderr,
                        "{} rows decided again with what their session had made",
                        o.rekeys.len()
                    );
                }
                (o.results, Some(o.wall), eng.policy_rev().to_owned())
            }
            Err(e) => return fail(stderr, e.to_string()),
        }
    };

    let header = Header {
        build: build_id(),
        policy_file: f
            .opt_str("policy")
            .unwrap_or_else(|| "(platform default)".into()),
        policy_rev,
        from_row,
        to_row,
        flags: args.join(" "),
    };
    let report = replay::build_report(&cases, &results, &labels, header, wall);

    if let Some(p) = f.opt_str("report")
        && let Err(e) = std::fs::write(&p, report.markdown())
    {
        return fail(stderr, format!("{p}: {e}"));
    }
    if f.bool("json") {
        match json_text::to_string_indent(&report) {
            Ok(t) => {
                let _ = writeln!(stdout, "{t}");
            }
            Err(e) => return fail(stderr, e.to_string()),
        }
    } else if !f.is_set("report") {
        let _ = stdout.write_all(report.markdown().as_bytes());
    }
    if let Some(p) = f.opt_str("sheet") {
        let sheet = replay::build_sheet(&corpus, &cases, &results, &labels, sheet_n, scope.seed)
            .map_err(|e| e.to_string())
            .and_then(|s| std::fs::write(&p, s).map_err(|e| format!("{p}: {e}")));
        if let Err(e) = sheet {
            return fail(stderr, e);
        }
    }
    if let Some(w) = wall {
        let secs = w.as_secs_f64().max(1e-9);
        let _ = writeln!(
            stderr,
            "{} keys run, {} rows, {secs:.1} s ({:.0} rows/s)",
            report.coverage.keys_run,
            report.coverage.rows,
            report.coverage.rows as f64 / secs
        );
    }
    0
}

/// The version, with `git describe` when this runs in a checkout.
fn build_id() -> String {
    let git = std::process::Command::new("git")
        .args(["describe", "--always", "--dirty"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned());
    match git {
        Some(g) => format!("callguard {} ({g})", crate::VERSION),
        None => format!("callguard {}", crate::VERSION),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_cmd(args: &[&str]) -> (i32, String, String) {
        let args: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run(&args, &mut out, &mut err);
        (
            code,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    }

    #[test]
    fn bad_flags_exit_64() {
        assert_eq!(run_cmd(&[]).0, 64);
        assert_eq!(run_cmd(&["--no-such-flag"]).0, 64);
        assert_eq!(run_cmd(&["--cases", "x", "--score-only"]).0, 64);
        assert_eq!(run_cmd(&["--cases", "x", "--resume"]).0, 64);
        assert_eq!(run_cmd(&["--cases", "x", "--from-row", "-1"]).0, 64);
    }

    #[test]
    fn missing_cases_file_is_a_setup_error() {
        let (code, _, err) = run_cmd(&["--cases", "does-not-exist.jsonl"]);
        assert!(
            code == 1 && err.contains("callguard replay:"),
            "{code} {err:?}"
        );
    }

    #[test]
    fn replays_a_small_corpus_in_process() {
        let dir = tempfile::tempdir().unwrap();
        let cases = dir.path().join("cases.jsonl");
        let line = serde_json::json!({
            "row": 1, "tool_use_id": "t1", "tool": "Bash", "input_sha256": "a",
            "input": {"command": "rm -rf /"}, "cwd": dir.path(), "cc": "ran",
            "logged": {"decision": "deny", "layer": "builtin", "rule": "rm-root"},
        });
        std::fs::write(&cases, format!("{line}\n")).unwrap();
        let rows = dir.path().join("rows.jsonl");
        let (code, out, err) = run_cmd(&[
            "--cases",
            cases.to_str().unwrap(),
            "--rows-out",
            rows.to_str().unwrap(),
            "--json",
        ]);
        assert_eq!(code, 0, "{err}");
        assert!(
            out.contains("\"keys_run\": 1") && out.contains("builtin"),
            "{out}"
        );
        let text = std::fs::read_to_string(&rows).unwrap();
        assert!(text.contains("\"layer\":\"builtin\""), "{text}");
        // Scoring the file needs no run.
        let (code, out, _) = run_cmd(&[
            "--cases",
            cases.to_str().unwrap(),
            "--rows-out",
            rows.to_str().unwrap(),
            "--score-only",
        ]);
        assert!(code == 0 && out.contains("n/a (score-only)"), "{out}");
    }
}
