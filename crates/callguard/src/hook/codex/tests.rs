use std::io::Cursor;
use std::sync::Mutex;

use serde_json::{Value, json};

use super::*;

fn verdict(d: Decision) -> Verdict {
    Verdict {
        schema: VERDICT_SCHEMA.into(),
        v: 1,
        id: "id1".into(),
        decision: d,
        enforced: true,
        reason: "because".into(),
        layer: "rules".into(),
        rule: "r1".into(),
        confidence: 1.0,
        policy_rev: String::new(),
        backend: String::new(),
        latency_ms: 0,
        warnings: Vec::new(),
    }
}

fn run(input: &str, opt: &Options, d: Decider) -> (String, String, i32) {
    let (mut o, mut e) = (Vec::new(), Vec::new());
    let code = codex(
        &mut Cursor::new(input.as_bytes().to_vec()),
        &mut o,
        &mut e,
        opt,
        d,
    );
    (
        String::from_utf8(o).unwrap(),
        String::from_utf8(e).unwrap(),
        code,
    )
}

fn payload(event: &str, tool: &str, input: Value) -> String {
    json!({
        "session_id": "s", "turn_id": "t", "transcript_path": null, "cwd": "/w/p",
        "hook_event_name": event, "model": "m", "permission_mode": "default",
        "tool_name": tool, "tool_input": input, "tool_use_id": "u",
    })
    .to_string()
}

fn bash(event: &str) -> String {
    payload(event, "Bash", json!({"command": "git push"}))
}

/// Runs one call and returns the requests the decider saw.
fn requests(tool: &str, input: Value, opt: &Options) -> (Vec<Request>, String, i32) {
    let seen = Mutex::new(Vec::new());
    let d = |r: &Request| {
        seen.lock().unwrap().push(r.clone());
        verdict(Decision::Allow)
    };
    let (out, err, code) = run(&payload(PRE, tool, input), opt, &d);
    assert!(out.is_empty(), "{out}");
    (seen.into_inner().unwrap(), err, code)
}

fn input_of(r: &Request) -> Value {
    serde_json::from_str(r.tool.input.as_deref().unwrap().get()).unwrap()
}

/// The decision in an answer, "" for no output. Also checks the shape Codex
/// accepts: it runs the tool on anything else.
fn decision(event: &str, out: &str) -> String {
    if out.is_empty() {
        return String::new();
    }
    let v: Value = serde_json::from_str(out).unwrap();
    let h = &v["hookSpecificOutput"];
    assert_eq!(h["hookEventName"], event, "{out}");
    if event == PRE {
        assert_ne!(h["permissionDecisionReason"].as_str(), Some(""), "{out}");
        h["permissionDecision"].as_str().unwrap().to_owned()
    } else {
        h["decision"]["behavior"].as_str().unwrap().to_owned()
    }
}

#[test]
fn the_decision_table() {
    use Decision::{Allow, Ask, Deny};
    let attended = Options::default();
    let unattended = Options {
        unattended: true,
        ..Default::default()
    };
    for (d, opt, pre, permission) in [
        (Allow, &attended, "", "allow"),
        (Ask, &attended, "deny", ""),
        (Deny, &attended, "deny", "deny"),
        (Allow, &unattended, "", "allow"),
        (Ask, &unattended, "deny", "deny"),
        (Deny, &unattended, "deny", "deny"),
    ] {
        for (event, want) in [(PRE, pre), (PERMISSION, permission)] {
            let (out, err, code) = run(&bash(event), opt, &|_| verdict(d));
            assert_eq!((code, err.as_str()), (0, ""), "{d:?} {event}");
            assert_eq!(decision(event, &out), want, "{d:?} {event}");
        }
    }
}

#[test]
fn an_ask_says_why_and_that_codex_cannot_ask() {
    let (out, _, _) = run(&bash(PRE), &Options::default(), &|_| verdict(Decision::Ask));
    assert!(
        out.contains("because [rules/r1]") && out.contains("cannot ask"),
        "{out}"
    );
}

#[test]
fn an_unenforced_verdict_says_nothing_except_a_skipped_judge() {
    let shadow = |_: &Request| Verdict {
        enforced: false,
        ..verdict(Decision::Deny)
    };
    let skipped = |_: &Request| Verdict {
        enforced: false,
        layer: "none".into(),
        rule: "judge-skipped-attended".into(),
        ..verdict(Decision::Ask)
    };
    for event in [PRE, PERMISSION] {
        let (out, _, code) = run(&bash(event), &Options::default(), &shadow);
        assert_eq!((out.as_str(), code), ("", 0), "{event}");
    }
    let (out, _, _) = run(&bash(PRE), &Options::default(), &skipped);
    assert_eq!(decision(PRE, &out), "deny");
    let (out, _, _) = run(&bash(PERMISSION), &Options::default(), &skipped);
    assert_eq!(out, "");
}

#[test]
fn approval_never_is_unattended() {
    let body = bash(PRE).replace("\"default\"", "\"bypassPermissions\"");
    let seen = Mutex::new(false);
    let d = |r: &Request| {
        *seen.lock().unwrap() = r.unattended;
        verdict(Decision::Allow)
    };
    run(&body, &Options::default(), &d);
    assert!(*seen.lock().unwrap());
}

#[test]
fn a_decider_panic_or_a_bad_context_file_blocks_both_events() {
    let panicking = |_: &Request| -> Verdict { panic!("boom") };
    let allow = |_: &Request| verdict(Decision::Allow);
    let bad_context = Options {
        context_file: "/definitely/not/here.json".into(),
        ..Default::default()
    };
    for event in [PRE, PERMISSION] {
        let (out, _, _) = run(&bash(event), &Options::default(), &panicking);
        assert_eq!(decision(event, &out), "deny", "{event}");
        let (out, _, _) = run(&bash(event), &bad_context, &allow);
        assert_eq!(decision(event, &out), "deny", "{event}");
    }
}

#[test]
fn input_codex_should_not_send_exits_2_with_a_reason() {
    let ok = json!({"command": "ls"});
    for body in [
        String::new(),
        "not json".into(),
        "[]".into(),
        "{}".into(),
        payload("PostToolUse", "Bash", ok.clone()),
        payload("", "Bash", ok.clone()),
        payload(PRE, "", ok.clone()),
        payload(PRE, "Bash", ok.clone()).replace("\"/w/p\"", "7"),
        payload(PRE, "Bash", ok.clone()).replace("\"/w/p\"", "\"\""),
        payload(PERMISSION, "Bash", json!({})),
        payload(PRE, "Bash", json!({"command": 7})),
        payload(PRE, "Bash", json!({"command": []})),
        payload(PRE, "Bash", json!("ls")),
        payload(PRE, "apply_patch", json!({})),
        payload(PERMISSION, "apply_patch", json!({"command": "rm -rf /"})),
    ] {
        let (out, err, code) = run(&body, &Options::default(), &|_| verdict(Decision::Allow));
        assert_eq!((out.as_str(), code), ("", 2), "{body}");
        assert!(err.contains("blocking the call"), "{body}: {err:?}");
    }
}

#[test]
fn a_shell_command_keeps_its_name_and_an_argv_becomes_a_line() {
    for (command, want) in [
        (json!("git push"), "git push"),
        (json!("bash -lc 'git push'"), "bash -lc 'git push'"),
        (json!(["bash", "-lc", "git push"]), "git push"),
        (json!(["/bin/sh", "-c", "a && b"]), "a && b"),
        (
            json!(["rm", "-rf", "a b", "it's"]),
            r"rm -rf 'a b' 'it'\''s'",
        ),
        (json!(["bash", "script.sh"]), "bash script.sh"),
    ] {
        let (seen, _, _) = requests("Bash", json!({ "command": command }), &Options::default());
        assert_eq!(seen[0].tool.name, "Bash");
        assert_eq!(seen[0].harness, "codex");
        assert_eq!(input_of(&seen[0])["command"], want);
    }
}

#[test]
fn a_tool_named_like_another_harness_tool_stays_unknown() {
    for (name, want) in [
        ("mcp__server__read", "mcp__server__read"),
        ("update_plan", "update_plan"),
        ("view_image", "view_image"),
        ("read", "codex:read"),
        ("Write", "codex:Write"),
        ("write_stdin", "write_stdin"),
        ("WebFetch", "codex:WebFetch"),
    ] {
        let (seen, _, _) = requests(name, json!({"path": "a"}), &Options::default());
        assert_eq!(seen[0].tool.name, want);
    }
}

fn patch(body: &str) -> Value {
    json!({ "command": format!("*** Begin Patch\n{body}\n*** End Patch") })
}

fn files(input: Value) -> Vec<(String, Value)> {
    let (seen, err, code) = requests("apply_patch", input, &Options::default());
    assert_eq!(code, 0, "{err}");
    seen.iter()
        .map(|r| {
            assert_eq!(r.tool.name, "apply_patch");
            let i = input_of(r);
            (i["file_path"].as_str().unwrap().to_owned(), i)
        })
        .collect()
}

#[test]
fn every_file_of_a_patch_is_checked() {
    let got = files(patch(
        "*** Add File: a.txt\n+one\n+two\n*** Delete File: /etc/passwd\n*** Update File: src/b.rs\n*** Move to: ~/c.rs\n@@\n-old\n+new\n ctx",
    ));
    let paths: Vec<&str> = got.iter().map(|f| f.0.as_str()).collect();
    assert_eq!(
        paths,
        ["/w/p/a.txt", "/etc/passwd", "/w/p/src/b.rs", "/w/p/~/c.rs"]
    );
    assert_eq!(got[0].1["content"], "one\ntwo\n");
    assert_eq!(got[1].1["delete"], true);
    // The lines after a move are the moved file's.
    assert_eq!(got[3].1["content"], "new\n");
}

#[test]
fn a_patch_header_is_found_however_codex_would_read_it() {
    // Codex trims header lines, strips CR and unwraps a heredoc.
    for command in [
        "  *** Begin Patch  \r\n   *** Add File: a\r\n+x\r\n  *** Delete File: b\r\n*** End Patch\r\n",
        "<<'EOF'\n*** Begin Patch\n*** Add File: a\n+x\n*** Delete File: b\n*** End Patch\nEOF\n",
        "*** Begin Patch\n*** Environment ID: local\n*** Add File: a\n+x\n*** Delete File: b\n*** End Patch",
    ] {
        let paths: Vec<String> = files(json!({ "command": command }))
            .into_iter()
            .map(|f| f.0)
            .collect();
        assert_eq!(paths, ["/w/p/a", "/w/p/b"], "{command:?}");
    }
}

#[test]
fn a_patch_that_cannot_be_read_is_blocked() {
    for command in [
        "",
        "*** Begin Patch\n*** Add File: a\n+x",
        "*** Add File: a\n*** End Patch",
        "*** Begin Patch\n*** End Patch",
        "*** Begin Patch\n*** Move to: a\n*** End Patch",
        "*** Begin Patch\n*** Rename File: a\n*** End Patch",
        "*** Begin Patch\n*** Add File: a\n+x\n*** Chmod File: a\n*** End Patch",
    ] {
        let body = payload(PRE, "apply_patch", json!({ "command": command }));
        let (out, err, code) = run(&body, &Options::default(), &|_| verdict(Decision::Allow));
        assert_eq!((out.as_str(), code), ("", 2), "{command:?}");
        assert!(!err.is_empty());
    }
}

#[test]
fn the_strictest_file_of_a_patch_decides() {
    let two = |event| {
        payload(
            event,
            "apply_patch",
            patch("*** Add File: ok\n+x\n*** Add File: bad\n+x"),
        )
    };
    for bad in [Decision::Ask, Decision::Deny] {
        let d = |r: &Request| {
            let path = input_of(r)["file_path"].as_str().unwrap().to_owned();
            verdict(if path.ends_with("/bad") {
                bad
            } else {
                Decision::Allow
            })
        };
        let (out, _, _) = run(&two(PRE), &Options::default(), &d);
        assert_eq!(decision(PRE, &out), "deny", "{bad:?}");
        let (out, _, _) = run(&two(PERMISSION), &Options::default(), &d);
        let want = if bad == Decision::Ask { "" } else { "deny" };
        assert_eq!(decision(PERMISSION, &out), want, "{bad:?}");
    }
    // An unchecked (shadowed) file keeps the whole patch from being allowed.
    let shadow_second = |r: &Request| Verdict {
        enforced: !input_of(r)["file_path"].as_str().unwrap().ends_with("/bad"),
        ..verdict(Decision::Allow)
    };
    let (out, _, _) = run(&two(PERMISSION), &Options::default(), &shadow_second);
    assert_eq!(out, "");
}

#[test]
fn the_project_is_the_sessions_directory_not_the_commands() {
    let dir = tempfile::tempdir().unwrap();
    let session = dir.path().join("p");
    std::fs::create_dir_all(session.join(".git")).unwrap();
    let opt = Options {
        session_dir: Some(session.clone()),
        ..Default::default()
    };
    let (seen, _, _) = requests("Bash", json!({"command": "ls"}), &opt);
    assert_eq!(seen[0].project_dir, session.to_string_lossy());
    assert_eq!(seen[0].cwd, "/w/p");

    // An intercepted patch names the session's directory itself.
    let body = payload(PRE, "apply_patch", patch("*** Delete File: a")).replace(
        "\"tool_use_id\"",
        &format!(
            "\"workspace_cwd\":{},\"tool_use_id\"",
            json!(session.to_string_lossy())
        ),
    );
    let got = Mutex::new(String::new());
    let d = |r: &Request| {
        got.lock().unwrap().clone_from(&r.project_dir);
        verdict(Decision::Allow)
    };
    run(&body, &Options::default(), &d);
    assert_eq!(*got.lock().unwrap(), session.to_string_lossy());
}

/// `PermissionRequest` gives a patch's paths the wrong base when the patch
/// runs in another directory, so a relative path is never allowed there.
#[test]
fn a_permission_request_never_allows_a_relative_patch_path() {
    let allow = |_: &Request| verdict(Decision::Allow);
    let deny = |_: &Request| verdict(Decision::Deny);
    for (body, want) in [
        ("*** Add File: a\n+x", ""),
        ("*** Add File: /w/p/a\n+x", "allow"),
        ("*** Add File: /w/p/a\n+x\n*** Delete File: b", ""),
    ] {
        let body = payload(PERMISSION, "apply_patch", patch(body));
        let (out, _, _) = run(&body, &Options::default(), &allow);
        assert_eq!(decision(PERMISSION, &out), want, "{body}");
        let (out, _, _) = run(&body, &Options::default(), &deny);
        assert_eq!(decision(PERMISSION, &out), "deny", "{body}");
    }
}

#[test]
fn a_patch_path_is_resolved_as_codex_resolves_it() {
    for (path, want) in [
        ("../x", "/w/x"),
        ("a/./b/../c", "/w/p/a/c"),
        ("../../../../etc/passwd", "/etc/passwd"),
        ("/w/p/../../etc//hosts", "/etc/hosts"),
        ("file:///etc/x", "/w/p/file:/etc/x"),
        ("%2e%2e/x", "/w/p/%2e%2e/x"),
        ("a\\..\\b", "/w/p/a\\..\\b"),
        ("$HOME/x", "/w/p/$HOME/x"),
    ] {
        assert_eq!(join_path("/w/p", path).unwrap().0, want, "{path}");
    }
    assert_eq!(join_path("C:\\w\\p", "..\\..\\..\\x").unwrap().0, "C:/x");
    assert!(join_path("/w/p", "a\0b").is_err());
}

/// The mapping against the real engine and the default rules.
#[test]
fn a_patch_meets_the_default_rules() {
    use crate::engine::{Engine, LoadOptions, LogTarget, Options as EngineOptions};
    use crate::policy::UserConfig;

    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("p");
    std::fs::create_dir_all(project.join(".git")).unwrap();
    let policy = dir.path().join("policy.json");
    std::fs::write(
        &policy,
        r#"{"policy_version":1,"llm":{"enabled":false},"nah":{"enabled":false}}"#,
    )
    .unwrap();
    let cwd = project.to_string_lossy().replace('\\', "/");
    let engine = Engine::load(LoadOptions {
        system_policy: Some(policy.to_string_lossy().into_owned()),
        project_dir: cwd.clone(),
        user_config_dir: UserConfig::None,
        options: EngineOptions {
            log: LogTarget::Off,
            ..Default::default()
        },
    })
    .unwrap();
    let verdicts = |body: &str| {
        let seen = Mutex::new(Vec::new());
        let d = |r: &Request| {
            let v = engine.decide(r);
            seen.lock()
                .unwrap()
                .push((v.decision, v.layer.clone(), v.rule.clone()));
            v
        };
        let input = payload(PRE, "apply_patch", patch(body)).replace("/w/p", &cwd);
        let (_, err, code) = run(&input, &Options::default(), &d);
        assert_eq!(code, 0, "{err}");
        seen.into_inner().unwrap()
    };
    for body in [
        "*** Add File: a\n+x",
        "*** Delete File: src/a",
        "*** Add File: $HOME/a\n+x",
    ] {
        let got = verdicts(body);
        assert_eq!(
            (got[0].0, got[0].2.as_str()),
            (Decision::Allow, "write-in-project"),
            "{body}"
        );
    }
    for body in ["*** Add File: ../x\n+x", "*** Delete File: a/../../x"] {
        assert_eq!(verdicts(body)[0].1, "none", "{body}");
    }
    let got = verdicts("*** Add File: ../.codex/config.toml\n+x");
    assert_eq!(
        (got[0].0, got[0].2.as_str()),
        (Decision::Deny, "self-protect-write")
    );
}

/// Payloads as Codex 0.179.0 sent them (ids shortened).
#[test]
fn recorded_payloads_are_read() {
    for (name, tool, files) in [
        ("codex_pre_bash.json", "Bash", 1),
        ("codex_pre_apply_patch_intercepted.json", "apply_patch", 1),
        ("codex_permission_mcp.json", "mcp__demo__touch", 1),
    ] {
        let p = format!("{}/testdata/hook/{name}", env!("CARGO_MANIFEST_DIR"));
        let body = std::fs::read_to_string(p).unwrap();
        let seen = Mutex::new(Vec::new());
        let d = |r: &Request| {
            seen.lock().unwrap().push(r.tool.name.clone());
            verdict(Decision::Allow)
        };
        let (_, err, code) = run(&body, &Options::default(), &d);
        assert_eq!(code, 0, "{name}: {err}");
        assert_eq!(seen.into_inner().unwrap(), vec![tool; files], "{name}");
    }
}
