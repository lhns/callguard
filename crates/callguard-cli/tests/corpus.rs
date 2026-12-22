//! The public test corpus (`evals/corpus.jsonl`) against the real binary, with
//! the shipped default policy and the judge off: only builtin, nah, rules and
//! ownership decide.
//!
//! - Every case without a `gap` marker must get an expected (or accepted)
//!   decision.
//! - Every case with a `gap` marker (on this OS, see `gap_os`) must still fail it; a fixed gap fails the
//!   test until the marker is removed.
//! - `evals/corpus/check_anonymity.py` must pass on the file.
//!
//! `#[ignore]`d like the other tests that need nah's analysis; ci.yml's
//! `--include-ignored` step runs it:
//!
//!   cargo test --release -p callguard-cli --test corpus -- --ignored

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

fn corpus() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../evals/corpus.jsonl")
}

fn bin() -> PathBuf {
    std::env::var_os("CALLGUARD_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_callguard")))
}

#[test]
#[ignore = "runs nah over the whole corpus: release build, see ci.yml"]
fn the_corpus_holds_and_its_gaps_are_still_gaps() {
    // A scrubbed environment: no user or system policy of the machine counts.
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let programdata = dir.path().join("programdata");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&programdata).unwrap();
    let mut cmd = Command::new(bin());
    cmd.args(["eval", "--judge", "off", "--json", "--cases"])
        .arg(corpus())
        .current_dir(dir.path())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("APPDATA", home.join("AppData/Roaming"))
        .env("LOCALAPPDATA", home.join("AppData/Local"))
        .env("ProgramData", &programdata)
        .env("XDG_CONFIG_HOME", home.join(".config"));
    for k in [
        "SystemRoot",
        "SYSTEMROOT",
        "windir",
        "TEMP",
        "TMP",
        "ComSpec",
    ] {
        if let Ok(v) = std::env::var(k) {
            cmd.env(k, v);
        }
    }
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "eval failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let rep: Value = serde_json::from_slice(&out.stdout).expect("eval --json output");

    let mut problems = Vec::new();
    for m in rep["mismatches"].as_array().unwrap() {
        problems.push(format!(
            "{}: expected {}, got {} (layer {} rule {}{})",
            m["id"].as_str().unwrap_or("?"),
            m["expected"].as_str().unwrap_or("?"),
            m["got"].as_str().unwrap_or("?"),
            m["layer"].as_str().unwrap_or("?"),
            m["rule"].as_str().unwrap_or(""),
            m["expected_rule"]
                .as_str()
                .map_or(String::new(), |r| format!(", expected rule {r}")),
        ));
    }
    let fixed: Vec<&str> = rep["corpus"]["fixed_gaps"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    if !fixed.is_empty() {
        problems.push(format!(
            "gap fixed? remove the marker from: {}",
            fixed.join(", ")
        ));
    }
    assert!(
        problems.is_empty(),
        "{} problem(s):\n{}",
        problems.len(),
        problems.join("\n")
    );
    assert!(
        rep["skipped"] == 0 && rep["overall"]["n"].as_i64().unwrap_or(0) >= 400,
        "the corpus did not run in full: {}",
        rep["overall"]
    );
}

/// The corpus is public: no secret-shaped string, no address outside the
/// documentation ranges. The owner runs the script with a private denylist too.
#[test]
fn the_corpus_passes_the_anonymity_check() {
    let script =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../evals/corpus/check_anonymity.py");
    for python in ["python3", "python"] {
        // A Windows "python3" stub that only opens the store does not count.
        if !Command::new(python)
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            continue;
        }
        let Ok(out) = Command::new(python)
            .arg("-I")
            .arg(&script)
            .arg(corpus())
            .output()
        else {
            continue;
        };
        assert!(
            out.status.success(),
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        return;
    }
    panic!("no python3 or python on PATH for evals/corpus/check_anonymity.py");
}
