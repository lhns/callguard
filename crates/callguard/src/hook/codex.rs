//! The Codex adapter: the `PreToolUse` and `PermissionRequest` command hooks.
//!
//! What Codex (0.179.0) does with a hook's answer decides the shape of this:
//!
//! - It runs the tool after `permissionDecision: ask`, after any exit code
//!   other than 0 and 2, after exit 2 with empty stderr, after unreadable
//!   JSON and after a timeout (unless the handler has `onFailure = "block"`).
//!   So an ask is a deny in `PreToolUse`, and every failure here is exit 2
//!   with a reason on stderr, which blocks in both events.
//! - stdout on exit 0 that is not JSON is ignored, so only a decision is ever
//!   written there.

use std::time::{Duration, Instant};

use super::*;
use crate::engine::resolve_project_dir;
use crate::rules::{KIND_OTHER, kind_of};

const CODEX_FIELDS: &[&str] = &[
    "hook_event_name",
    "tool_name",
    "tool_input",
    "session_id",
    "tool_use_id",
    "cwd",
    "permission_mode",
    "workspace_cwd",
];

/// How long a patch's files may take together before the rest counts as
/// unchecked. It stays under the 15 s hook timeout the README configures.
const PATCH_BUDGET: Duration = Duration::from_secs(10);

const PRE: &str = "PreToolUse";
const PERMISSION: &str = "PermissionRequest";

const NEEDS_PERSON: &str =
    "It needs a person's approval, which Codex cannot ask for from this hook.";

#[derive(Deserialize, Default)]
#[serde(default)]
struct CodexInput {
    #[serde(deserialize_with = "nullable")]
    hook_event_name: String,
    #[serde(deserialize_with = "nullable")]
    tool_name: String,
    #[serde(deserialize_with = "raw_some")]
    tool_input: Option<Box<RawValue>>,
    #[serde(deserialize_with = "nullable")]
    session_id: String,
    #[serde(deserialize_with = "nullable")]
    tool_use_id: String,
    #[serde(deserialize_with = "nullable")]
    cwd: String,
    #[serde(deserialize_with = "nullable")]
    permission_mode: String,
    /// The session's directory, sent when `cwd` is a patch's own directory.
    #[serde(deserialize_with = "nullable")]
    workspace_cwd: String,
}

/// What one verdict asks of Codex. Later variants win when a patch has
/// several files.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Answer {
    Allow,
    /// Not enforced (shadow mode, no judge): say nothing.
    Pass,
    /// A person has to decide.
    Ask(String),
    /// callguard could not evaluate the call.
    Failed(String),
    Deny(String),
}

fn answer(v: &Verdict, unattended: bool) -> Answer {
    // `llm.when: unattended` leaves the call to "the harness's own prompt";
    // Codex has none before the call runs, so here it is an ask.
    if !v.enforced && v.rule != "judge-skipped-attended" {
        return Answer::Pass;
    }
    match v.decision {
        Decision::Allow => Answer::Allow,
        Decision::Deny => Answer::Deny(deny_message(v)),
        Decision::Ask if unattended => Answer::Deny(deny_message(v)),
        Decision::Ask if v.layer == LAYER_FALLBACK => Answer::Failed(deny_message(v)),
        Decision::Ask => Answer::Ask(deny_message(v)),
    }
}

/// The Codex `PreToolUse` and `PermissionRequest` hooks. Returns the exit
/// code: 0 with a JSON decision or no output, 2 with the reason on stderr.
///
/// | verdict | `PreToolUse` | `PermissionRequest` |
/// | --- | --- | --- |
/// | allow | nothing | allow |
/// | ask | deny | nothing: the person is asked |
/// | deny | deny | deny |
pub fn codex(
    input: &mut dyn Read,
    out: &mut dyn Write,
    err_out: &mut dyn Write,
    opt: &Options,
    d: Decider,
) -> i32 {
    blocking_on_panic(err_out, &std::cell::Cell::new(false), |e| {
        codex_inner(input, &mut *out, e, opt, d)
    })
}

/// Exit 2 with a reason: Codex blocks the call in both events. An empty
/// reason would not, so there always is one.
fn refuse(err_out: &mut dyn Write, cause: &str) -> i32 {
    let _ = writeln!(err_out, "callguard: {cause}; blocking the call");
    2
}

fn codex_inner(
    input: &mut dyn Read,
    out: &mut dyn Write,
    err_out: &mut dyn Write,
    opt: &Options,
    d: Decider,
) -> i32 {
    let (in0, err) = parse_partial::<CodexInput>(input, CODEX_FIELDS);
    if let Some(e) = err {
        return refuse(err_out, &format!("bad hook input: {e}"));
    }
    let event = match in0.hook_event_name.as_str() {
        PRE => PRE,
        PERMISSION => PERMISSION,
        other => return refuse(err_out, &format!("unknown hook event {other:?}")),
    };
    if in0.tool_name.is_empty() {
        return refuse(err_out, "bad hook input: missing tool_name");
    }
    if in0.cwd.is_empty() {
        return refuse(err_out, "bad hook input: missing cwd");
    }
    let (calls, relative) = match tool_calls(&in0.tool_name, in0.tool_input, &in0.cwd) {
        Ok(c) => c,
        Err(e) => {
            return refuse(
                err_out,
                &format!("cannot read this {} call: {e}", in0.tool_name),
            );
        }
    };

    let mut base = new_request("codex");
    // `bypassPermissions` and `dontAsk` mean Codex asks nobody.
    base.unattended = opt.unattended
        || matches!(
            in0.permission_mode.as_str(),
            "bypassPermissions" | "dontAsk"
        );
    base.permission_mode = in0.permission_mode;
    base.session_id = in0.session_id;
    base.tool_use_id = in0.tool_use_id;
    base.cwd = in0.cwd;
    // The model picks a command's working directory, so the project is the
    // session's, not the call's.
    let session_dir = Some(in0.workspace_cwd)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            opt.session_dir
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned())
        });
    if let Some(cwd) = session_dir {
        base.project_dir = resolve_project_dir(&Request {
            cwd,
            ..Default::default()
        });
    }

    let started = Instant::now();
    let mut worst = Answer::Allow;
    for (i, tool) in calls.into_iter().enumerate() {
        let mut req = base.clone();
        req.tool = tool;
        let a = if i > 0 && started.elapsed() > PATCH_BUDGET {
            let v = fallback(Some(&req), "the patch has too many files to check in time");
            answer(&v, req.unattended)
        } else {
            let v = run_decider(d, opt, &mut req);
            answer(&v, req.unattended)
        };
        worst = worst.max(a);
        // Nothing later can change what is sent.
        if matches!(worst, Answer::Deny(_)) || (event == PRE && worst > Answer::Pass) {
            break;
        }
    }

    // `PermissionRequest` names the session's directory even for a patch that
    // runs in another one (a shell call with `workdir` or `cd`), so a relative
    // path there may not be the file that gets written: never allow on it.
    if event == PERMISSION && relative && worst == Answer::Allow {
        worst = Answer::Pass;
    }

    let decision = match (event, worst) {
        (PRE, Answer::Ask(m) | Answer::Failed(m)) => Some(pre_deny(&format!("{m} {NEEDS_PERSON}"))),
        (PRE, Answer::Deny(m)) => Some(pre_deny(&m)),
        (PERMISSION, Answer::Allow) => Some(permission(serde_json::json!({"behavior": "allow"}))),
        (PERMISSION, Answer::Failed(m) | Answer::Deny(m)) => Some(permission(
            serde_json::json!({"behavior": "deny", "message": m}),
        )),
        _ => None,
    };
    let Some(decision) = decision else {
        return 0;
    };
    let written = json_text::to_string(&decision)
        .map_err(|e| e.to_string())
        .and_then(|b| {
            out.write_all(format!("{b}\n").as_bytes())
                .map_err(|e| e.to_string())
        });
    match written {
        Ok(()) => 0,
        Err(e) => refuse(err_out, &format!("could not write the decision: {e}")),
    }
}

fn pre_deny(reason: &str) -> serde_json::Value {
    serde_json::json!({"hookSpecificOutput": {
        "hookEventName": PRE,
        "permissionDecision": "deny",
        "permissionDecisionReason": reason,
    }})
}

fn permission(decision: serde_json::Value) -> serde_json::Value {
    serde_json::json!({"hookSpecificOutput": {
        "hookEventName": PERMISSION,
        "decision": decision,
    }})
}

// --- Tool mapping -----------------------------------------------------------

fn raw(v: &serde_json::Value) -> Result<Box<RawValue>, String> {
    serde_json::value::to_raw_value(v).map_err(|e| e.to_string())
}

/// The callguard calls one Codex call stands for (one per file of a patch,
/// else one), and whether a patch names a relative path.
fn tool_calls(
    name: &str,
    input: Option<Box<RawValue>>,
    cwd: &str,
) -> Result<(Vec<ToolCall>, bool), String> {
    let object = || -> Result<serde_json::Map<String, serde_json::Value>, String> {
        let text = input.as_deref().map_or("null", RawValue::get);
        serde_json::from_str(text).map_err(|_| "tool_input is not an object".to_owned())
    };
    match name {
        "Bash" => {
            let mut o = object()?;
            let input = match o.get("command") {
                Some(serde_json::Value::String(_)) => input,
                Some(serde_json::Value::Array(a)) => {
                    let command = argv_command(a)?;
                    o.insert("command".into(), command.into());
                    Some(raw(&o.into())?)
                }
                _ => return Err("no command".into()),
            };
            let call = ToolCall {
                name: name.into(),
                input,
            };
            Ok((vec![call], false))
        }
        "apply_patch" => {
            let o = object()?;
            let patch = o
                .get("command")
                .and_then(serde_json::Value::as_str)
                .ok_or("no patch")?;
            let (files, relative) = patch_files(patch, cwd)?;
            let calls = files
                .iter()
                .map(|f| {
                    Ok(ToolCall {
                        name: name.into(),
                        input: Some(raw(&f.input())?),
                    })
                })
                .collect::<Result<_, String>>()?;
            Ok((calls, relative))
        }
        _ => {
            let call = ToolCall {
                name: tool_name(name),
                input,
            };
            Ok((vec![call], false))
        }
    }
}

/// The name a tool goes into the policy under. callguard's kind table is
/// shared by all harnesses, and a Codex extension or dynamic tool may be
/// called `read` or `Write` without being one, so such a name is prefixed and
/// stays unknown. MCP tools and `view_image` (reads `path`) are what they say.
fn tool_name(name: &str) -> String {
    if name == "view_image" || name.starts_with("mcp__") || kind_of(name) == KIND_OTHER {
        name.to_owned()
    } else {
        format!("codex:{name}")
    }
}

/// An argv as the command line the rules read: the script of `bash -lc
/// <script>`, else the quoted words.
fn argv_command(argv: &[serde_json::Value]) -> Result<String, String> {
    let words = argv
        .iter()
        .map(|a| a.as_str().ok_or("command has a non-string argument"))
        .collect::<Result<Vec<_>, _>>()?;
    if let [shell, flag, script] = words[..] {
        let shell = shell.rsplit(['/', '\\']).next().unwrap_or(shell);
        if matches!(shell, "bash" | "sh" | "zsh") && matches!(flag, "-c" | "-lc") {
            return Ok(script.to_owned());
        }
    }
    if words.is_empty() {
        return Err("empty command".into());
    }
    let quote = |w: &str| {
        if !w.is_empty()
            && w.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_./=:,@%+".contains(&b))
        {
            w.to_owned()
        } else {
            format!("'{}'", w.replace('\'', r"'\''"))
        }
    };
    Ok(words.iter().map(|w| quote(w)).collect::<Vec<_>>().join(" "))
}

/// What a patch does to one file.
#[derive(Debug, PartialEq, Eq)]
struct PatchFile {
    path: String,
    op: PatchOp,
    removed: String,
    added: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PatchOp {
    Add,
    Update,
    Delete,
    /// The destination of a move; its source is an `Update`.
    MoveTo,
}

impl PatchFile {
    /// Input shaped like Claude's `Write` and `Edit`, so path and content
    /// rules read it.
    fn input(&self) -> serde_json::Value {
        match self.op {
            PatchOp::Add | PatchOp::MoveTo => {
                serde_json::json!({"file_path": self.path, "content": self.added})
            }
            PatchOp::Update => serde_json::json!({
                "file_path": self.path,
                "old_string": self.removed,
                "new_string": self.added,
            }),
            PatchOp::Delete => serde_json::json!({"file_path": self.path, "delete": true}),
        }
    }
}

/// A patch path as Codex resolves it (`PathUri::join`): against `cwd`, with
/// `.` and `..` taken by name, before any symlink. `~` and `$VAR` are names.
/// The second value says whether `path` was relative.
fn join_path(cwd: &str, path: &str) -> Result<(String, bool), String> {
    if path.contains('\0') {
        return Err("a path with a NUL byte".into());
    }
    let windows = cwd.starts_with("\\\\") || cwd.as_bytes().get(1) == Some(&b':');
    let slashes = |s: &str| {
        if windows {
            s.replace('\\', "/")
        } else {
            s.to_owned()
        }
    };
    let (cwd, path) = (slashes(cwd), slashes(path));
    let relative = !(path.starts_with('/') || windows && path.as_bytes().get(1) == Some(&b':'));
    let full = if relative {
        format!("{cwd}/{path}")
    } else {
        path
    };
    let root = full.len() - full.trim_start_matches('/').len();
    // A drive letter stays.
    let anchor = usize::from(windows && root == 0);
    let mut parts: Vec<&str> = Vec::new();
    for part in full.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if parts.len() > anchor {
                    parts.pop();
                }
            }
            p => parts.push(p),
        }
    }
    Ok((format!("{}{}", &full[..root], parts.join("/")), relative))
}

/// Every file a patch writes, moves or deletes, and whether any path in it is
/// relative. It reads at least as many
/// headers as Codex's parser (`apply-patch/src/streaming_parser.rs`), which
/// trims a header line before matching it: a line Codex takes as context is
/// at worst one path too many. Anything it cannot read is an error.
fn patch_files(patch: &str, cwd: &str) -> Result<(Vec<PatchFile>, bool), String> {
    let mut lines: Vec<&str> = patch.trim().lines().collect();
    // The heredoc wrapper Codex's lenient mode strips.
    if lines.len() >= 4
        && matches!(lines[0], "<<EOF" | "<<'EOF'" | "<<\"EOF\"")
        && lines.last().is_some_and(|l| l.ends_with("EOF"))
    {
        lines.pop();
        lines.remove(0);
    }
    if lines.first().map(|l| l.trim()) != Some("*** Begin Patch")
        || lines.last().map(|l| l.trim()) != Some("*** End Patch")
    {
        return Err("the patch lacks its begin or end line".into());
    }
    let mut relative = false;
    let mut files: Vec<PatchFile> = Vec::new();
    // The file that + and - lines belong to.
    let mut at = 0;
    for line in &lines[1..lines.len() - 1] {
        let t = line.trim();
        let header = [
            ("*** Add File: ", PatchOp::Add),
            ("*** Update File: ", PatchOp::Update),
            ("*** Delete File: ", PatchOp::Delete),
            ("*** Move to: ", PatchOp::MoveTo),
        ]
        .into_iter()
        .find_map(|(m, op)| t.strip_prefix(m).map(|p| (p, op)));
        if let Some((path, op)) = header {
            if op == PatchOp::MoveTo && files.is_empty() {
                return Err("a move without a file".into());
            }
            let (path, was_relative) = join_path(cwd, path)?;
            relative |= was_relative;
            files.push(PatchFile {
                path,
                op,
                removed: String::new(),
                added: String::new(),
            });
            at = files.len() - 1;
        } else if line.starts_with("***")
            && !(t == "*** End of File" || t.starts_with("*** Environment ID:"))
        {
            return Err(format!("unknown patch line {t:?}"));
        } else if let Some(f) = files.get_mut(at) {
            if let Some(a) = line.strip_prefix('+') {
                f.added.push_str(a);
                f.added.push('\n');
            } else if let Some(r) = line.strip_prefix('-') {
                f.removed.push_str(r);
                f.removed.push('\n');
            }
        }
    }
    if files.is_empty() {
        return Err("the patch names no file".into());
    }
    Ok((files, relative))
}

#[cfg(test)]
mod tests;
