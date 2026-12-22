//! The engine: policy loading, the pipeline (builtin, nah, rules, llm) and the
//! common finishing steps.
//!
//! The deadline of `decide` is the policy's `deadline_ms`, counted from the
//! call. Nah is a [`NahEngine`] held in `Options`; the default is a supervised
//! child process running nah.

use std::collections::HashSet;
use std::panic::{self, AssertUnwindSafe};
use std::path::Path;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::value::RawValue;
use sha2::{Digest, Sha256};

use crate::backend::{self, Backend};
use crate::declog::{self, ShadowVerdict};
use crate::fallback::{fallback_verdict, new_id, panic_message};
use crate::hostmeta::{self, Meta};
use crate::judge::{self, JudgeError, JudgeResult};
use crate::nah::{NahEngine, NahRequest, NahResult, NahVerdict};
use crate::ownership::{self, Analysis};
use crate::permissions::Permissions;
use crate::policy::{self, Policy, UserConfig, quote_string};
use crate::rules::{self, Builtin, Call, CallInput, Env, Set};
use crate::schema::{
    Decision, Facts, LAYER_BUILTIN, LAYER_FALLBACK, LAYER_LLM, LAYER_NAH, LAYER_NONE, LAYER_RULES,
    REQUEST_SCHEMA, Request, VERDICT_SCHEMA, Verdict,
};
use crate::transcript::{self, Message as TMessage};

/// Where the decision log goes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum LogTarget {
    /// The policy's `log.path`, else the default location.
    #[default]
    Default,
    /// No log.
    Off,
    /// This file, over the policy's `log.path`.
    File(String),
}

/// Tunes an [`Engine`]. Unset values mean the policy's settings.
#[derive(Default)]
pub struct Options {
    /// Replaces the policy's configured LLM backend (eval and tests).
    pub backend: Option<Arc<dyn Backend>>,
    /// Where the decision log goes, over the policy's setting.
    pub log: LogTarget,
    /// The nah engine; `None` means a supervised child process.
    pub nah_engine: Option<Arc<dyn NahEngine>>,
    /// The engine that runs in this process, used when the policy says
    /// `nah.engine: "inprocess"` and `nah_engine` is unset. `None` keeps the
    /// child process.
    pub nah_inprocess: Option<Arc<dyn NahEngine>>,
    /// The clock; `None` means the system clock.
    pub now: Option<Arc<dyn Fn() -> SystemTime + Send + Sync>>,
    /// Extra files the self-protection rules guard, such as an explicit
    /// `--policy` file.
    pub protect_paths: Vec<String>,
    /// Warnings from policy loading, copied into every verdict.
    pub warnings: Vec<String>,
    /// Keeps nah facts (request.facts and the nah summary) away from the judge;
    /// `eval --facts off` uses it.
    pub omit_facts: bool,
    /// Turns off the git and gh probing for the judge (eval and tests).
    pub no_host_meta: bool,
    /// When > 0, replaces the policy's `llm.timeout_ms` (and raises the
    /// deadline to fit); eval uses it.
    pub llm_timeout_ms: i64,
    /// Skips the judge whatever the policy says: the pipeline ends as with
    /// `llm.enabled: false` (replay never calls a backend).
    pub judge_off: bool,
}

/// Selects the policy layers for [`Engine::load`].
#[derive(Default)]
pub struct LoadOptions {
    /// System layer file; None means the platform default. A missing default
    /// file is not an error; a missing explicit file is.
    pub system_policy: Option<String>,
    /// Selects `<project_dir>/.callguard/policy.json`; "" skips it.
    pub project_dir: String,
    /// Where the user layer lives, or that there is none.
    pub user_config_dir: UserConfig,
    pub options: Options,
}

/// The judge call; tests replace it.
type JudgeFn = Box<
    dyn Fn(&dyn Backend, &judge::Config, judge::Input, Instant) -> Result<JudgeResult, JudgeError>
        + Send
        + Sync,
>;

/// The host probe with its runner bound; tests replace it.
type ProbeFn =
    Box<dyn Fn(&str, &[Vec<String>], Option<&Meta>, Instant) -> Option<Meta> + Send + Sync>;

struct Inner {
    pol: Policy,
    rev: String,
    opts: Options,
    env: Env,
    builtin: Builtin,
    rules: Set,
    perms: Permissions,
    /// The policy's additional directories, normalized.
    extra_dirs: Vec<String>,
    /// None when logging is off.
    logger: Option<declog::Logger>,
    nah: Arc<dyn NahEngine>,
    judge: JudgeFn,
    /// Host observations for the judge; None when probing is off.
    probe: Option<ProbeFn>,
}

/// Decides tool calls against one merged policy. Safe for concurrent use.
pub struct Engine {
    inner: Arc<Inner>,
}

/// Why an engine could not be built (invalid policy, bad rule, load error).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct EngineError(pub String);

/// What the pipeline hands back before the common finishing steps.
struct Outcome {
    v: Verdict,
    /// The deciding layer's own mode is enforce.
    layer_enforced: bool,
    in_tok: i64,
    out_tok: i64,
    /// An llm deny turned into ask by the deny streak.
    escalated: bool,
    /// Shadow-mode layers that did not end the pipeline.
    shadow: Vec<ShadowVerdict>,
    warnings: Vec<String>,
    /// A shadowed layer failed, so the call went through unanalysed: with
    /// `on_no_verdict: ask` a verdict from layer none becomes an ask.
    analysis_gap: bool,
}

impl Outcome {
    fn new(v: Verdict, layer_enforced: bool) -> Outcome {
        Outcome {
            v,
            layer_enforced,
            in_tok: 0,
            out_tok: 0,
            escalated: false,
            shadow: Vec::new(),
            warnings: Vec::new(),
            analysis_gap: false,
        }
    }

    fn fallback(req: &Request, cause: &str) -> Outcome {
        Outcome::new(fallback_verdict(Some(req), cause), true)
    }
}

fn decided(decision: Decision, layer: &str, rule: &str, reason: &str) -> Outcome {
    let mut v = blank_verdict(decision, layer);
    v.rule = rule.into();
    v.reason = reason.into();
    v.confidence = 1.0;
    Outcome::new(v, true)
}

/// A verdict with only decision and layer set; `finish` fills in the identity.
fn blank_verdict(decision: Decision, layer: &str) -> Verdict {
    Verdict {
        schema: String::new(),
        v: 0,
        id: String::new(),
        decision,
        enforced: false,
        reason: String::new(),
        layer: layer.into(),
        rule: String::new(),
        confidence: 0.0,
        policy_rev: String::new(),
        backend: String::new(),
        latency_ms: 0,
        warnings: Vec::new(),
    }
}

/// A duration in the form `250ms`, `1.5s`, `2m3s`, for whole milliseconds.
fn format_duration(ms: u64) -> String {
    if ms < 1000 {
        return format!("{ms}ms");
    }
    let (secs, rem) = (ms / 1000, ms % 1000);
    let (h, m, s) = (secs / 3600, secs % 3600 / 60, secs % 60);
    let frac = if rem == 0 {
        String::new()
    } else {
        format!(".{rem:03}").trim_end_matches('0').to_owned()
    };
    if h > 0 {
        format!("{h}h{m}m{s}{frac}s")
    } else if m > 0 {
        format!("{m}m{s}{frac}s")
    } else {
        format!("{s}{frac}s")
    }
}

/// RFC 3339 in UTC, with the fraction only when it is not zero.
fn rfc3339_nano(t: SystemTime) -> String {
    let nanos = t
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as i128);
    time::OffsetDateTime::from_unix_timestamp_nanos(nanos)
        .ok()
        .and_then(|dt| {
            dt.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_default()
}

impl Engine {
    /// Builds an engine from an already merged policy. Unset settings take their
    /// defaults; rules are used as given (use `policy::default()` for the
    /// default rules).
    pub fn new(pol: Policy, mut opts: Options) -> Result<Engine, EngineError> {
        let mut pol = policy::with_defaults(pol);
        if opts.llm_timeout_ms > 0 {
            if let Some(llm) = pol.llm.as_mut() {
                llm.timeout_ms = opts.llm_timeout_ms;
            }
            pol.deadline_ms = pol.deadline_ms.max(opts.llm_timeout_ms + 2000);
        }
        let problems = policy::validate(&pol, false);
        if !problems.is_empty() {
            return Err(EngineError(format!(
                "invalid policy: {}",
                problems.join("; ")
            )));
        }
        let env = Env::host();
        let set = Set::compile(&pol.rules, &env)
            .map_err(|e| EngineError(format!("invalid policy: {e}")))?;
        let (perms, perm_warnings) = Permissions::compile(&pol.permissions, &env)
            .map_err(|e| EngineError(format!("invalid policy: {e}")))?;
        opts.warnings.extend(perm_warnings);
        let mut extra_dirs = Vec::new();
        for d in &pol.permissions.additional_directories {
            match crate::permissions::vet_dir(&env, d) {
                Ok(dir) => extra_dirs.push(dir),
                Err(why) => opts.warnings.push(format!(
                    "permissions.additionalDirectories {} ignored: {why}",
                    quote_string(d)
                )),
            }
        }
        let builtin = Builtin::new(env.clone(), &pol.disable_builtin, &opts.protect_paths)
            .map_err(|e| EngineError(e.to_string()))?;
        let probe: Option<ProbeFn> = if opts.no_host_meta {
            None
        } else {
            Some(Box::new(|cwd, commands, have, deadline| {
                hostmeta::probe(&hostmeta::exec_runner, cwd, commands, have, deadline)
            }))
        };
        let logger = match log_path(&pol, &opts) {
            Ok(None) => None,
            Ok(Some(p)) => {
                let l = pol.log.clone().unwrap_or_default();
                Some(
                    declog::Logger::new(&p)
                        .with_rotation(l.max_bytes.max(0) as u64, l.keep.max(0) as usize),
                )
            }
            Err(warning) => {
                opts.warnings.push(warning);
                None
            }
        };
        let in_process = pol.nah.as_ref().is_some_and(policy::Nah::in_process);
        let nah = opts
            .nah_engine
            .clone()
            .or_else(|| opts.nah_inprocess.clone().filter(|_| in_process))
            .unwrap_or_else(default_nah_engine);
        let rev = policy::rev(&pol);
        Ok(Engine {
            inner: Arc::new(Inner {
                pol,
                rev,
                opts,
                env,
                builtin,
                rules: set,
                perms,
                extra_dirs,
                logger,
                nah,
                judge: Box::new(|b, cfg, input, deadline| judge::judge(b, cfg, input, deadline)),
                probe,
            }),
        })
    }

    /// Reads and merges the policy layers and builds an engine.
    pub fn load(opts: LoadOptions) -> Result<Engine, EngineError> {
        let l = policy::load(&policy::LoadOptions {
            system_policy: opts.system_policy.clone(),
            project_dir: opts.project_dir.clone(),
            user_config_dir: opts.user_config_dir.clone(),
        })
        .map_err(|e| EngineError(e.0))?;
        let problems = l.problems();
        if !problems.is_empty() {
            return Err(EngineError(format!(
                "invalid policy: {}",
                problems.join("; ")
            )));
        }
        let mut o = opts.options;
        o.warnings.extend(l.warnings.iter().cloned());
        // The system default directory is protected by a built-in glob; an
        // explicit --policy file and the user layer file are protected here.
        let user_file = policy::user_path(&opts.user_config_dir);
        // `rm -rf ~/.config/callguard` names the directory, not the file.
        let user_dir = user_file.as_deref().and_then(|f| {
            std::path::Path::new(f)
                .parent()
                .map(|p| p.to_string_lossy().into_owned())
        });
        for p in [opts.system_policy, user_file, user_dir]
            .into_iter()
            .flatten()
        {
            if let Ok(abs) = std::path::absolute(&p) {
                o.protect_paths.push(abs.to_string_lossy().into_owned());
            }
        }
        Engine::new(l.policy, o)
    }

    /// The merged policy the engine uses.
    pub fn policy(&self) -> &Policy {
        &self.inner.pol
    }

    /// "sha256:<hex>" of the merged policy.
    pub fn policy_rev(&self) -> &str {
        &self.inner.rev
    }

    /// The verdict for `req`. Never fails: every failure becomes a fallback
    /// verdict (ask, or deny when unattended), and it returns before the policy
    /// deadline. A panic in a layer becomes a fallback too.
    pub fn decide(&self, req: &Request) -> Verdict {
        let inner = &self.inner;
        let start = inner.now();
        let deadline = Duration::from_millis(inner.pol.deadline_ms.max(0) as u64);
        let t0 = Instant::now();

        // The pipeline runs on its own thread so that a layer which ignores its
        // deadline (a stuck judge) cannot hold the call past the policy
        // deadline; the thread is left to finish on its own.
        let (tx, rx) = mpsc::channel();
        let nah_ms = Arc::new(AtomicI64::new(0));
        let (worker, worker_req, worker_nah) =
            (Arc::clone(inner), req.clone(), Arc::clone(&nah_ms));
        let spawned = std::thread::Builder::new()
            .name("callguard-pipeline".into())
            .spawn(move || {
                let out = panic::catch_unwind(AssertUnwindSafe(|| {
                    worker.pipeline(&worker_req, t0 + deadline, &worker_nah)
                }))
                .unwrap_or_else(|p| {
                    Outcome::fallback(
                        &worker_req,
                        &format!("internal error: {}", panic_message(&*p)),
                    )
                });
                let _ = tx.send(out);
            });
        let out = match spawned {
            Err(e) => Outcome::fallback(req, &format!("internal error: {e}")),
            Ok(_) => match rx.recv_timeout(deadline) {
                Ok(out) => out,
                Err(mpsc::RecvTimeoutError::Timeout) => Outcome::fallback(
                    req,
                    &format!(
                        "deadline of {} exceeded",
                        format_duration(deadline.as_millis() as u64)
                    ),
                ),
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    Outcome::fallback(req, "internal error: the pipeline ended without an answer")
                }
            },
        };
        panic::catch_unwind(AssertUnwindSafe(|| {
            inner.finish(req, out, start, nah_ms.load(Ordering::Relaxed))
        }))
        .unwrap_or_else(|p| {
            // Last resort: finish itself panicked.
            fallback_verdict(
                Some(req),
                &format!("internal error: {}", panic_message(&*p)),
            )
        })
    }
}

/// nah in a child process of this executable. This crate's own tests must not
/// start one, so they get the stand-in that delegates.
#[cfg(not(test))]
fn default_nah_engine() -> Arc<dyn NahEngine> {
    Arc::new(crate::supervisor::SupervisedEngine::current())
}

#[cfg(test)]
fn default_nah_engine() -> Arc<dyn NahEngine> {
    Arc::new(crate::nah::DelegatingEngine)
}

/// Time left for the rest of the pipeline when nah's hard deadline is cut to fit
/// the call's.
const NAH_MARGIN_MS: u64 = 200;

/// What nah gave when it gave no answer: a delegate that records the gap, with
/// partial coverage.
fn no_parse(cause: &str) -> NahResult {
    NahResult {
        verdict: NahVerdict::Delegate,
        rule: String::new(),
        reason: cause.to_owned(),
        coverage: "partial".into(),
        facts: Some(Facts {
            source: "nah".into(),
            coverage: "partial".into(),
            gaps: vec![format!("nah gave no analysis: {cause}")],
            ..Default::default()
        }),
        warnings: Vec::new(),
        calls: Vec::new(),
    }
}

const NO_HUMAN: &str =
    "No human is available to approve this call; ask the user to approve it or add a policy rule.";

impl Inner {
    fn now(&self) -> SystemTime {
        self.opts.now.as_ref().map_or_else(SystemTime::now, |f| f())
    }

    /// Applies shadow mode, the unattended rule, identity and logging.
    fn finish(&self, req: &Request, out: Outcome, start: SystemTime, nah_ms: i64) -> Verdict {
        let mut v = out.v.clone();
        v.schema = VERDICT_SCHEMA.into();
        v.v = 1;
        v.id = new_id();
        v.policy_rev = self.rev.clone();
        // A rule the system policy lists in `enforce` stays enforced in a
        // shadow policy; every other verdict does not.
        let listed = !v.rule.is_empty() && self.pol.enforce.contains(&v.rule);
        v.enforced = out.layer_enforced
            && v.layer != LAYER_NONE
            && (self.pol.mode != policy::MODE_SHADOW || listed);
        v.warnings = self
            .opts
            .warnings
            .iter()
            .chain(&out.warnings)
            .cloned()
            .collect();
        // No deterministic verdict because an analysis failed (nah, the
        // deadline): the owner may want a human to see it (ADR 0011). Read
        // tools stay as they are.
        if !v.enforced
            && self.pol.on_no_verdict == "ask"
            && (v.layer == LAYER_FALLBACK || (v.layer == LAYER_NONE && out.analysis_gap))
            && rules::kind_of(&req.tool.name) != rules::KIND_READ
        {
            v.enforced = true;
            if v.layer == LAYER_NONE {
                v.decision = Decision::Ask;
                v.reason = format!(
                    "callguard could not analyse this call ({}); a human should confirm",
                    v.reason.trim_end_matches('.')
                );
            }
        }
        if v.enforced
            && v.decision == Decision::Ask
            && req.unattended
            && self.pol.unattended_ask == "deny"
        {
            v.decision = Decision::Deny;
            v.reason.push(' ');
            v.reason.push_str(NO_HUMAN);
        }
        v.latency_ms = self
            .now()
            .duration_since(start)
            .map_or(0, |d| d.as_millis() as i64);
        if let Err(e) = self.log(req, &v, &out, nah_ms) {
            v.warnings.push(format!("decision log: {e}"));
        }
        v
    }

    fn log(&self, req: &Request, v: &Verdict, out: &Outcome, nah_ms: i64) -> std::io::Result<()> {
        let Some(logger) = &self.logger else {
            return Ok(());
        };
        let include_input = self.pol.log.as_ref().is_some_and(|l| l.include_input);
        let mut ent = declog::Entry {
            ts: rfc3339_nano(self.now()),
            id: v.id.clone(),
            session_id: req.session_id.clone(),
            tool_use_id: req.tool_use_id.clone(),
            harness: req.harness.clone(),
            tool: req.tool.name.clone(),
            kind: rules::kind_of(&req.tool.name).into(),
            input_sha256: input_sha256(req),
            decision: v.decision.as_str().into(),
            enforced: v.enforced,
            layer: v.layer.clone(),
            rule: v.rule.clone(),
            confidence: v.confidence,
            backend: v.backend.clone(),
            policy_rev: v.policy_rev.clone(),
            latency_ms: v.latency_ms,
            nah_ms,
            unattended: req.unattended,
            input_tokens: out.in_tok,
            output_tokens: out.out_tok,
            escalated: out.escalated,
            shadow: out.shadow.clone(),
            ..Default::default()
        };
        if v.layer != LAYER_LLM || include_input {
            ent.reason = v.reason.clone();
        }
        if include_input {
            // The log outlives the session and is read by people and tools:
            // secrets in the input and the reason do not go in.
            ent.reason = crate::redact::redact(&ent.reason);
            ent.input = req.tool.input.as_deref().map(redact_input);
        }
        logger.append(&ent)
    }

    /// Runs builtin, nah, rules and llm in order; the first layer that decides
    /// wins (design section 4).
    fn pipeline(&self, req: &Request, deadline: Instant, nah_ms: &AtomicI64) -> Outcome {
        if (!req.schema.is_empty() && req.schema != REQUEST_SCHEMA) || (req.v != 0 && req.v != 1) {
            return Outcome::fallback(req, "unsupported request schema");
        }
        if req.tool.name.is_empty() {
            return Outcome::fallback(req, "request has no tool name");
        }
        let project_dir = resolve_project_dir(req);
        let mut warns: Vec<String> = Vec::new();
        let mut additional_dirs = self.extra_dirs.clone();
        for d in &req.additional_dirs {
            match crate::permissions::vet_dir(&self.env, d) {
                Ok(dir) if !additional_dirs.contains(&dir) => additional_dirs.push(dir),
                Ok(_) => {}
                Err(why) => warns.push(format!(
                    "additional_dirs {} ignored: {why}",
                    quote_string(d)
                )),
            }
        }
        let call = Call::new(
            CallInput {
                harness: req.harness.clone(),
                tool: req.tool.name.clone(),
                input: req.tool.input.clone(),
                cwd: req.cwd.clone(),
                project_dir: project_dir.clone(),
                context: req.context.clone(),
                unattended: req.unattended,
                session_id: req.session_id.clone(),
                additional_dirs,
            },
            &self.env,
        );

        // A project that is the home directory or a root says nothing about
        // what is "inside the project"; the in-project rules stay quiet.
        if call.project_ignored && call.path.is_some() {
            warns.push(format!(
                "project directory {project_dir} is the home directory or a file system root: no path counts as inside the project"
            ));
        }

        // What this session and this command made themselves (design section
        // 4, "Ownership"): read lazily, only a few verdicts need it.
        let analysis_cell = std::cell::OnceCell::new();
        let own = || -> &Analysis {
            analysis_cell.get_or_init(|| {
                if call.kind == rules::KIND_SHELL && !call.command.is_empty() {
                    ownership::analyze(
                        &self.env,
                        &call.command,
                        &call.cwd,
                        &req.session_id,
                        req.owned.as_ref(),
                    )
                } else {
                    Analysis::default()
                }
            })
        };

        // 0 builtin
        if let Some(hit) = self.builtin.check(&call) {
            let mut out = decided(hit.decision, LAYER_BUILTIN, &hit.id, &hit.reason);
            out.warnings = warns;
            return out;
        }

        // 1 nah. A layer in shadow mode records what it would have decided and
        // the pipeline goes on, so a shadowed nah never hides the layers behind it.
        let mut shadow: Vec<ShadowVerdict> = Vec::new();
        let mut nah_res: Option<NahResult> = None;
        // Why nah gave no answer, when the layer is enforced: nah is required,
        // so the call may be refused or asked about but never allowed.
        let mut nah_failure: Option<String> = None;
        let mut nah_gap = false;
        let nah = self.pol.nah.clone().unwrap_or_default();
        if nah.is_enabled() {
            let shadowed = nah.mode == policy::MODE_SHADOW;
            let input = req
                .tool
                .input
                .clone()
                .unwrap_or_else(|| RawValue::from_string("null".into()).expect("null is JSON"));
            // The hard deadline of the nah process never runs past the call's
            // own; the rest of the call needs a little time to answer.
            let left = deadline.saturating_duration_since(Instant::now());
            let timeout_ms = (nah.timeout_ms.max(0) as u64)
                .min((left.as_millis() as u64).saturating_sub(NAH_MARGIN_MS))
                .max(1);
            let nah_started = Instant::now();
            let res = self.nah.decide(&NahRequest {
                tool: req.tool.name.clone(),
                input,
                cwd: req.cwd.clone(),
                project_dir: project_dir.clone(),
                guards: nah.guards.clone(),
                budget_ms: nah.budget_ms.max(0) as u64,
                timeout_ms,
            });
            nah_ms.store(nah_started.elapsed().as_millis() as i64, Ordering::Relaxed);
            match res {
                Err(e) => {
                    // No parse: the facts say so, so nothing later treats the
                    // call as understood.
                    warns.push(format!("nah skipped: {e}"));
                    nah_res = Some(no_parse(&e.to_string()));
                    if shadowed {
                        nah_gap = true;
                        // What enforcing would have done, so a shadow rollout
                        // can count nah failures.
                        let would = fallback_verdict(Some(req), &e.to_string());
                        shadow.push(ShadowVerdict {
                            layer: LAYER_NAH.into(),
                            decision: would.decision.as_str().into(),
                            rule: "nah".into(),
                        });
                    } else {
                        nah_failure = Some(e.to_string());
                    }
                }
                Ok(res) if res.verdict == NahVerdict::Block => {
                    let rule = if res.rule.is_empty() {
                        "nah".to_owned()
                    } else {
                        format!("nah:{}", res.rule)
                    };
                    // The git operation nah blocks touches only what this
                    // session or this command made: nah's block does not stand
                    // and the pipeline goes on as if nah had delegated.
                    let owned_target = match res.rule.as_str() {
                        "git-worktree-discard" => own().worktree.waived(),
                        "git-hard-reset" => own().discard.waived(),
                        "git-force-push" => own().force_push.waived(),
                        _ => None,
                    };
                    if let Some(what) = owned_target {
                        warns.push(format!(
                            "nah {} not applied: {what} was made by this session",
                            res.rule
                        ));
                        shadow.push(ShadowVerdict {
                            layer: LAYER_NAH.into(),
                            decision: "deny".into(),
                            rule,
                        });
                        warns.extend(res.warnings.iter().cloned());
                        nah_res = Some(res);
                    } else {
                        // A guard listed in `enforce` stops the call even
                        // while nah is shadowed.
                        if !shadowed || self.pol.enforce.contains(&rule) {
                            let mut out = decided(Decision::Deny, LAYER_NAH, &rule, &res.reason);
                            out.warnings = warns;
                            out.warnings.extend(res.warnings);
                            return out;
                        }
                        warns.push(format!("shadow nah: would deny ({rule}): {}", res.reason));
                        shadow.push(ShadowVerdict {
                            layer: LAYER_NAH.into(),
                            decision: "deny".into(),
                            rule,
                        });
                        // The pipeline goes on as if nah had delegated: its warnings
                        // and facts count. A Block result is a hole for the
                        // permission rules (`parse_has_hole`), so they act as before.
                        warns.extend(res.warnings.iter().cloned());
                        nah_res = Some(res);
                    }
                }
                Ok(mut res) => {
                    warns.append(&mut res.warnings);
                    nah_res = Some(res);
                }
            }
        }

        // 2 rules: the regex rules and the permission rules, the stricter
        // decision wins and a regex rule wins a tie, except between two
        // allows, where the user's own permission rule is the one named (a
        // default allow such as `read-only-command` would hide it).
        let stops = |read: &Call| self.perms.stops(read);
        let mut regex_hit = self
            .rules
            .match_stopping(&call, nah_res.as_ref(), &stops, &[]);
        // A rule about git work that is not the session's: when every git
        // operation it names touches only what this session or command made,
        // the rule does not apply, and the next rule that matches (`sudo`, say)
        // still can.
        let mut skipped: Vec<&str> = Vec::new();
        while let Some(m) = &regex_hit {
            let (family, rule) = match m.id.as_str() {
                "git-discard" => (&own().discard, "git-discard"),
                "git-force-push" => (&own().force_push, "git-force-push"),
                "infra-destroy" => (&own().k8s, "infra-destroy"),
                "ssh-remote-destructive" => (&own().k8s, "ssh-remote-destructive"),
                _ => break,
            };
            let waived = match rule {
                "infra-destroy" | "ssh-remote-destructive" => own().k8s_waived(rule),
                _ => family.waived(),
            };
            let Some(what) = waived else { break };
            warns.push(format!(
                "rule {rule} not applied: {what} was made by this session"
            ));
            skipped.push(rule);
            regex_hit = self
                .rules
                .match_stopping(&call, nah_res.as_ref(), &stops, &skipped);
        }
        let perm_hit = self.perms.check(&call, nah_res.as_ref());
        let perm_wins = match (&regex_hit, &perm_hit) {
            (Some(r), Some(p)) => {
                p.decision > r.decision
                    || (p.decision == Decision::Allow && r.decision == Decision::Allow)
            }
            (None, Some(_)) => true,
            _ => false,
        };
        let verdict = match (regex_hit, perm_hit) {
            (_, Some(p)) if perm_wins => Some((p.decision, p.rule, p.reason)),
            (Some(r), _) => {
                let reason = if r.description.is_empty() {
                    format!("policy rule {}", r.id)
                } else {
                    r.description
                };
                Some((r.decision, r.id, reason))
            }
            _ => None,
        };
        // Without nah's parse an allow cannot stand; a deny or ask can.
        let verdict = verdict.filter(|(d, _, _)| nah_failure.is_none() || *d != Decision::Allow);
        // A deletion of something critical needs a human: no allow rule and no
        // judge can pass it. A deny (nah, a rule) is stricter and went first.
        // Without nah's parse the fallback would ask too; this names the cause.
        if !matches!(verdict, Some((Decision::Deny, ..)))
            && let Some((id, why)) =
                self.critical_removal(&call, nah_res.as_ref(), &project_dir, &own().exempt)
        {
            let mut out = decided(Decision::Ask, LAYER_BUILTIN, id, &why);
            out.warnings = warns;
            out.shadow = shadow;
            return out;
        }
        if let Some((decision, rule, reason)) = verdict {
            let mut out = decided(decision, LAYER_RULES, &rule, &reason);
            out.warnings = warns;
            out.shadow = shadow;
            return out;
        }
        if let Some(cause) = nah_failure {
            // The judge is skipped: it would read the call without the parse
            // that makes its answer safe to trust.
            let mut out = Outcome::fallback(
                req,
                &format!("nah, the command parser, failed ({cause}) and no rule decided the call"),
            );
            out.v.rule = "nah".into();
            out.warnings = warns;
            out.shadow = shadow;
            return out;
        }

        // 3 llm
        if self.opts.judge_off || !self.pol.llm_enabled() {
            let mut v = blank_verdict(Decision::Ask, LAYER_NONE);
            v.reason = "no callguard layer decided this call".into();
            let mut out = Outcome::new(v, false);
            out.analysis_gap = nah_gap;
            out.warnings = warns;
            out.shadow = shadow;
            return out;
        }
        if !req.unattended
            && self
                .pol
                .llm
                .as_ref()
                .is_some_and(|l| l.when == "unattended")
        {
            // No binding opinion: the harness asks the person itself.
            let mut v = blank_verdict(Decision::Ask, LAYER_NONE);
            v.rule = "judge-skipped-attended".into();
            v.reason =
                "llm.when is unattended and a person is present, so the judge was skipped".into();
            let mut out = Outcome::new(v, false);
            out.analysis_gap = nah_gap;
            out.warnings = warns;
            out.shadow = shadow;
            return out;
        }
        let facts = self.judge_facts(req, nah_res.as_ref());
        let mut out = self.run_llm(req, &call, &project_dir, facts, nah_res.as_ref(), deadline);
        warns.append(&mut out.warnings);
        out.warnings = warns;
        out.shadow = shadow;
        out
    }

    /// Why the call deletes something critical (`rm-critical`) or changes a
    /// tree outside the project recursively (`rm-outside-project`), if it
    /// does: from nah's argv and from the raw command text.
    fn critical_removal(
        &self,
        call: &Call,
        nah_res: Option<&NahResult>,
        project_dir: &str,
        exempt: &[String],
    ) -> Option<(&'static str, String)> {
        if call.kind != rules::KIND_SHELL || call.command.is_empty() {
            return None;
        }
        let nah: Vec<Vec<String>> = nah_res
            .into_iter()
            .flat_map(|r| &r.calls)
            .filter_map(|c| c.argv.clone())
            .collect();
        let commands: Vec<&str> = call.exec_commands().collect();
        for (id, outside, what) in [
            ("rm-critical", false, "deletes a critical target"),
            (
                "rm-outside-project",
                true,
                "recursively changes a path outside the project",
            ),
        ] {
            if self.pol.disable_builtin.iter().any(|d| d == id) {
                continue;
            }
            if let Some(why) = rules::critical_target(
                &self.env,
                &call.cwd,
                project_dir,
                &nah,
                &commands,
                exempt,
                outside,
            ) {
                return Some((id, format!("{what}: {why}; a human should confirm")));
            }
        }
        None
    }

    /// What the judge learns about the parse of the call: the host's facts,
    /// else what nah reported when it delegated.
    fn judge_facts(&self, req: &Request, nah_res: Option<&NahResult>) -> Option<Facts> {
        if self.opts.omit_facts {
            return None;
        }
        if let Some(f) = &req.facts {
            return Some(f.clone());
        }
        nah_res.map(|r| {
            r.facts.clone().unwrap_or_else(|| Facts {
                source: "nah".into(),
                coverage: r.coverage.clone(),
                ..Default::default()
            })
        })
    }

    fn run_llm(
        &self,
        req: &Request,
        call: &Call,
        project_dir: &str,
        facts: Option<Facts>,
        nah_res: Option<&NahResult>,
        deadline: Instant,
    ) -> Outcome {
        let llm = self.pol.llm.clone().unwrap_or_default();
        let enforced = llm.mode != policy::MODE_SHADOW;
        let fail = |rule: &str, backend_name: &str, cause: &str, warns: Vec<String>| {
            let mut v = fallback_verdict(Some(req), cause);
            v.rule = rule.into();
            v.backend = backend_name.into();
            let mut out = Outcome::new(v, enforced);
            out.warnings = warns;
            out
        };

        let b = match self.backend(&llm.backend) {
            Ok(b) => b,
            Err(e) => {
                let cause = match e {
                    NoBackend::Missing => format!(
                        "llm backend {} is not configured",
                        quote_string(&llm.backend)
                    ),
                    NoBackend::Unavailable(e) => format!(
                        "llm backend {} unavailable: {e}",
                        quote_string(&llm.backend)
                    ),
                };
                return fail("backend", "", &cause, Vec::new());
            }
        };
        if let Some(dc) = req.context.get("data_class").filter(|d| !d.is_empty())
            && !b.data_classes().contains(dc)
        {
            let name = b.name();
            return fail(
                "data-class",
                &name,
                &format!(
                    "data class {} may not be sent to backend {name}",
                    quote_string(dc)
                ),
                Vec::new(),
            );
        }

        let mut warns: Vec<String> = Vec::new();
        let (msgs, terr) = self.transcript(req);
        if let Some(e) = terr {
            warns.push(format!("transcript unreadable: {e}"));
        }
        let mut input = judge::Input {
            harness: req.harness.clone(),
            tool: req.tool.name.clone(),
            kind: call.kind.clone(),
            tool_input: req.tool.input.clone(),
            cwd: req.cwd.clone(),
            project_dir: project_dir.to_owned(),
            context: req.context.clone(),
            unattended: req.unattended,
            transcript: msgs,
            notes: req.notes.clone(),
            ..Default::default()
        };
        if llm.instructions != Some(false) {
            input.instructions = req.instructions.clone();
        }
        let mut meta = req.meta.clone();
        if let Some(probe) = &self.probe
            && !req.cwd.is_empty()
            && call.kind == rules::KIND_SHELL
        {
            let commands = probe_argvs(call, nah_res);
            meta = probe(&req.cwd, &commands, req.meta.as_ref(), deadline);
        }
        if let Some(m) = meta {
            input.git_status = m.git_status;
            input.repo_visibility = m.repo_visibility;
        }
        if let Some(f) = &facts {
            input.facts = serde_json::to_string(f)
                .ok()
                .and_then(|s| RawValue::from_string(s).ok());
        }

        let jdeadline =
            deadline.min(Instant::now() + Duration::from_millis(llm.timeout_ms.max(0) as u64));
        let cfg = judge::Config {
            environment: llm.environment.clone(),
            block: llm.block.clone(),
            allow_exceptions: llm.allow_exceptions.clone(),
            min_confidence: llm.min_confidence.unwrap_or(policy::DEFAULT_MIN_CONFIDENCE),
        };
        let res = match (self.judge)(b.as_ref(), &cfg, input, jdeadline) {
            Ok(r) => r,
            Err(e) => {
                let name = b.name();
                let rule = if name.is_empty() {
                    "judge".to_owned()
                } else {
                    name.clone()
                };
                return fail(&rule, &name, &format!("the llm judge failed: {e}"), warns);
            }
        };
        // The judge saw a cut input and nah did not see all of the call: the part
        // nobody read may hold the payload (padding pushes it past the cut).
        // Only an allow is doubted: a deny stands.
        if res.decision == Decision::Allow
            && res.input_cut
            && crate::permissions::parse_has_hole(call, nah_res)
        {
            warns.push(
                "llm allow ignored: the tool input was cut for the judge and the command parse is incomplete"
                    .into(),
            );
            return fail(
                "input-cut",
                &b.name(),
                "the tool input was too long for the llm judge to read in full and the command parse is incomplete",
                warns,
            );
        }
        let d = res.decision;
        let mut v = blank_verdict(d, LAYER_LLM);
        v.rule = res.rule;
        v.reason = res.reason;
        v.confidence = res.confidence;
        v.backend = b.name();
        let mut out = Outcome::new(v, enforced);
        out.in_tok = res.input_tokens;
        out.out_tok = res.output_tokens;
        out.warnings = warns;
        if d == Decision::Deny
            && enforced
            && self.pol.mode != policy::MODE_SHADOW
            && !req.unattended
            && self.streak_reached(req)
        {
            out.v.decision = Decision::Ask;
            out.escalated = true;
            out.warnings.push("deny streak: escalated to human".into());
        }
        out
    }

    /// Reads this session's recent llm denies from the decision log.
    fn streak_reached(&self, req: &Request) -> bool {
        let Some(ds) = &self.pol.deny_streak else {
            return false;
        };
        let Some(logger) = &self.logger else {
            return false;
        };
        if req.session_id.is_empty() {
            return false;
        }
        let Ok(entries) = declog::read_tail(logger.path(), &req.session_id) else {
            return false;
        };
        let (consecutive, total) = declog::llm_denies(&entries);
        (ds.consecutive > 0 && consecutive as i64 >= ds.consecutive)
            || (ds.total > 0 && total as i64 >= ds.total)
    }

    /// The judge's view of the conversation, newest within the policy limits.
    /// Assistant text survives only as the referent of a user reply
    /// (`transcript::referents`), and calls the guard blocked earlier are
    /// marked. The second value is a read error, which is only a warning.
    fn transcript(&self, req: &Request) -> (Vec<TMessage>, Option<String>) {
        let Some(t) = &req.transcript else {
            return (Vec::new(), None);
        };
        let lim = self
            .pol
            .llm
            .as_ref()
            .and_then(|l| l.transcript.clone())
            .unwrap_or_default();
        let (max_messages, max_bytes) = (
            lim.max_messages.max(0) as usize,
            lim.max_bytes.max(0) as usize,
        );
        let mut msgs: Vec<TMessage> = Vec::new();
        let mut err = None;
        if !t.messages.is_empty() {
            for m in &t.messages {
                match m.role.as_str() {
                    transcript::ROLE_USER
                    | transcript::ROLE_ASSISTANT
                    | transcript::ROLE_TOOL_CALL
                    | transcript::ROLE_THIRD_PARTY => msgs.push(TMessage {
                        role: m.role.clone(),
                        text: m.text.clone(),
                        tool: m.tool.clone(),
                        input: m.input.clone(),
                        id: m.id.clone(),
                        outcome: String::new(),
                    }),
                    transcript::ROLE_OUTCOME if transcript::valid_outcome(&m.outcome) => {
                        msgs.push(TMessage {
                            role: m.role.clone(),
                            id: m.id.clone(),
                            outcome: m.outcome.clone(),
                            ..Default::default()
                        });
                    }
                    _ => {}
                }
            }
            let pending = transcript::drop_pending(msgs, &req.tool.name, req.tool.input.as_deref());
            msgs = transcript::limit(transcript::referents(pending), max_messages, max_bytes);
        } else if !t.path.is_empty()
            && (t.format == "claude-jsonl" || (t.format.is_empty() && req.harness == "claude"))
        {
            match transcript::read_claude_messages(&t.path) {
                Ok(m) => {
                    let pending =
                        transcript::drop_pending(m, &req.tool.name, req.tool.input.as_deref());
                    msgs =
                        transcript::limit(transcript::referents(pending), max_messages, max_bytes);
                }
                Err(e) => err = Some(e.to_string()),
            }
        }
        if !msgs.is_empty() {
            msgs = transcript::mark_blocked(msgs, &self.blocked_calls(req));
        }
        (msgs, err)
    }

    /// The tool_use ids of this session that callguard itself denied (enforced),
    /// from the decision log.
    fn blocked_calls(&self, req: &Request) -> HashSet<String> {
        let Some(logger) = &self.logger else {
            return HashSet::new();
        };
        if req.session_id.is_empty() {
            return HashSet::new();
        }
        let Ok(entries) = declog::read_tail(logger.path(), &req.session_id) else {
            return HashSet::new();
        };
        entries
            .into_iter()
            .filter(|e| !e.tool_use_id.is_empty() && e.enforced && e.decision == "deny")
            .map(|e| e.tool_use_id)
            .collect()
    }
}

/// SHA-256 of the input exactly as the harness sent it: the bytes are kept
/// untouched from parse to hash, so the log ties to what the host ran.
/// `input` with every string value run through `redact`. The input is kept as
/// written when nothing changes, so the key order of a clean input survives.
fn redact_input(input: &RawValue) -> Box<RawValue> {
    fn walk(v: &mut serde_json::Value) -> bool {
        match v {
            serde_json::Value::String(s) => {
                let r = crate::redact::redact(s);
                let changed = r != *s;
                *s = r;
                changed
            }
            serde_json::Value::Array(a) => a.iter_mut().fold(false, |c, x| walk(x) | c),
            serde_json::Value::Object(m) => m.values_mut().fold(false, |c, x| walk(x) | c),
            _ => false,
        }
    }
    let kept = || input.to_owned();
    let Ok(mut v) = serde_json::from_str::<serde_json::Value>(input.get()) else {
        return kept();
    };
    if !walk(&mut v) {
        return kept();
    }
    serde_json::value::to_raw_value(&v).unwrap_or_else(|_| kept())
}

fn input_sha256(req: &Request) -> String {
    hex::encode(Sha256::digest(req.tool.input_str().as_bytes()))
}

/// `req.project_dir` if set, else the nearest directory at or above `req.cwd`
/// that contains `.git`, else `req.cwd`.
pub fn resolve_project_dir(req: &Request) -> String {
    if !req.project_dir.is_empty() {
        return req.project_dir.clone();
    }
    if req.cwd.is_empty() {
        return String::new();
    }
    // Each directory up to the root; "." for a bare relative name.
    for dir in Path::new(&req.cwd).ancestors() {
        let dir = if dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            dir
        };
        if std::fs::metadata(dir.join(".git")).is_ok() {
            return dir.to_string_lossy().into_owned();
        }
    }
    req.cwd.clone()
}

/// The commands of a shell call, one argv each, for host probing: what nah
/// unwrapped the call into, and the rough words of the raw text, which still
/// read `git push origin $BRANCH`, a call nah cannot spell. Probing only gives
/// the judge more to read, so a wrong guess costs a git call, not a verdict.
fn probe_argvs(call: &Call, nah_res: Option<&NahResult>) -> Vec<Vec<String>> {
    let parsed = nah_res
        .into_iter()
        .flat_map(|r| &r.calls)
        .filter_map(|c| c.argv.clone());
    let rough = call
        .raw_commands
        .iter()
        .flat_map(|c| hostmeta::rough_argvs(c));
    parsed.chain(rough).collect()
}

/// Where the decision log goes for `pol` and `opts` (None = no log). The error
/// is a warning: there is no home to put the default log in.
pub(crate) fn log_path(pol: &Policy, opts: &Options) -> Result<Option<String>, String> {
    if opts.log == LogTarget::Off || pol.log.as_ref().is_some_and(|l| l.disabled) {
        return Ok(None);
    }
    if let LogTarget::File(path) = &opts.log {
        return Ok(Some(path.clone()));
    }
    if let Some(l) = &pol.log
        && !l.path.is_empty()
    {
        return Ok(Some(l.path.clone()));
    }
    declog::default_path().map(Some).ok_or_else(|| {
        "no decision log: the home directory is unknown (set log.path to choose a place)".into()
    })
}

mod handback;

/// Why the judge's backend cannot be had.
enum NoBackend {
    /// The policy names no such backend.
    Missing,
    Unavailable(String),
}

impl Inner {
    /// The injected backend, else the policy's backend `name`.
    fn backend(&self, name: &str) -> Result<Arc<dyn Backend>, NoBackend> {
        if let Some(b) = &self.opts.backend {
            return Ok(Arc::clone(b));
        }
        let cfg = self.pol.backends.get(name).ok_or(NoBackend::Missing)?;
        backend::from_config(cfg)
            .map(Arc::from)
            .map_err(|e| NoBackend::Unavailable(e.to_string()))
    }
}

#[cfg(test)]
mod tests;
