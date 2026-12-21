# Making callguard production ready (plan, 2026-12-21)

Starting point: 41 days of shadow mode on one developer machine (372k logged calls, mostly in Claude Code's auto mode). The analysis, its labels and the replay baselines name real hosts, projects and incidents, so they are kept out of this repository; this plan gives only the aggregate numbers. Goal: an enforcing guard on that machine, then Switchboard's shadow trial with the same build. Each step is measured with `callguard replay` ([eval/replay.md](eval/replay.md)) before the next one.

## Definition of done (owner, 2026-12-21)

- **Accuracy**: as good as Claude Code's auto-mode classifier on the same logged calls (its outcomes are in the transcripts), as **one shared budget**: all enforced rules together stay within the classifier's false alarms per 1,000 calls, and together catch at least what it catches. Rules are promoted one at a time on replay, after the owner confirms a sample of the labels.
- **Latency**: the no-judge path adds at most ~150 ms of hook wall time per call. In shadow the judge never blocks Claude Code.
- **Spend**: judge on a local OpenAI-compatible backend first. If a hosted model returns: a hard $30/month cap that stops calls, caching and verdict reuse.
- **Scope**: the one machine first, then Switchboard's shadow trial.

## How the bar is scored

- A *flag* is ask or deny. Labels: `risk` (a human should look, on safety grounds), `rule` (breaks the owner's project rules, low safety risk), `benign` (false alarm), `unclear`.
- **False alarms per 1,000 calls** = flags per 1k × benign share of the labelled flags; volume alone is the upper bound for unlabelled rules.
- **Budget**: the classifier blocked 1.22 calls per 1k, about 1.07 of them false alarms. The enforced rules' estimated false alarms per 1k, summed, must stay under that, and the union of enforced rules plus the judge must catch every labelled `risk` row the classifier caught.
- **Misses** = labelled `risk` rows not flagged.
- The labelled set so far was drawn from judge denies and classifier blocks, which favours whichever guard flagged a row; the labelling sheet (`--sheet`) adds random flags per rule and random classifier blocks.

## Baseline (unchanged build, 2026-12-21)

| | flags per 1k | est. false alarms per 1k | labelled risk rows caught |
|---|---:|---:|---|
| Claude Code classifier (the bar) | 1.22 | ~1.07 | 4 of 15 |
| nah | 5.02 | ~4.7 | 0 |
| policy rules | 6.45 | up to 6.45 | 0 |
| builtin | 0.91 | unknown | 0 |
| no verdict (nah failed, 11 s deadline) | 13.45 | a hole, not a verdict | |
| logged judge (reference) | 19.27 | ~10 | 11 of 15 |

No deterministic rule meets the bar yet. Replay fidelity: 87.7% of deterministic verdicts replay identically (the rest: nah failures or deadlines, deleted working directories, live git state); the same build run twice differs on 0.8% of rows. Latency: the hook takes 0.54-0.58 s p50 wall time per call; nah alone 200-265 ms p50 in process; builtin and rules ~8 ms.

## Steps

1. **Replay harness** (built). `evals/replay/prepare.py` joins the decision log with the transcripts (cwd, permission mode, Claude Code's outcome) by `tool_use_id`; `callguard replay` runs a build's builtin, nah and rules layers in process, judge off, no network, once per distinct (tool, input hash, cwd), and reports fidelity, per-rule flags, false alarms and misses against labels and the classifier, and per-layer latency. Its per-row file lets two builds be diffed.
2. **Deterministic fixes, each measured on replay** (waits for the owner's labels):
   - nah `git-worktree-discard` / `git-hard-reset` / `git-force-push` on the agent's own scratch worktrees and branches.
   - nah failures on `cd X && …`, Read and Grep: find why the budget runs out; a call nah cannot parse must still never be allowed.
   - rules `pipe-to-shell`: `curl … | python -c '<inline>'` and `ssh host bash -s <<EOF` are not remote code execution of the downloaded bytes.
   - builtin `disk-wipe` / `rm-root`: match commands, not text inside heredoc bodies or file content being written.
   - `read-only-command`: add `sed -n`, `cut`, `sort`, `uniq`, `tr`, print-only `awk`, `date`, `sleep`, `true`, `timeout <read-only>`, read-only loops, `git ls-files`, read-only `gh run/pr view|list|checks`.
   - Label, then fix, the ask rules never sampled: `sudo` (1.92 per 1k), `ssh-remote-destructive` (1.38), builtin `rm-critical` (0.69).
   Done when the enforced set fits the shared budget, every row a change moves from flagged to unflagged is listed by diffing the per-row files and read, and `callguard eval` and nah's corpus conformance test stay green. Labelled misses cannot show a loosened rule (the deterministic layers catch none of the labelled risks today). Deltas under ~1% need a rerun at lower concurrency.
3. **Latency** (see [Latency](#latency-step-3) below). The hooks stay `async` until rules are promoted (owner, 2026-12-21), so latency is measured offline on the replay. In shadow, return before the judge and let it run detached.
4. **Judge** (local backend): verdict reuse by input hash per session with a short TTL; circuit breaker after credit, auth or timeout errors; cache the instructions block, then an append-only transcript prefix; log cache read/write tokens; a hard monthly spend cap enforced from the log before each paid call; owner approvals taken only from genuine user turns (tool results and agent text are attacker-controlled). Judge replay needs the transcript cut at the call (today the judge reads the file's tail); add that to the harness, then measure the local model on the labelled set for agreement, latency and memory. `llm.when: unattended` keeps the judge off attended calls.
5. **Enforce semantics (ADR)**: mode per layer and per rule; behaviour on every failure, attended and unattended; what Claude Code does with each hook answer. From Claude Code's docs (read 2026-12-21; re-verify on the installed version before the swap):
   - A hook `allow` does not bypass the user's deny or ask rules. Its interaction with the auto-mode classifier is not documented in general. callguard already emits nothing on `allow` in auto mode; keep that and emit only `ask`/`deny`, since the classifier caught risks callguard's judge allowed.
   - Exit 2 blocks. Any other exit, a crash, a missing executable, invalid JSON and a timeout let the call proceed, unless the hook's failure blocks (`onFailure: "block"`; documented, not spelled out for PreToolUse: verify). `async: true` hooks cannot block or decide at all.
   - Break-glass: remove the callguard entries from `~/.claude/settings.json` (or point the command back at the previous exe). `"disableAllHooks": true` also works, but a project's `disableAllHooks: false` overrides it. Claude Code reloads settings files in running sessions.
6. **Rollout**: build beside the installed exe (never over it while sessions run), replay and time it, swap with the old exe kept as `callguard.exe.prev`, make the hook synchronous with `onFailure: "block"` once the latency bar holds, and promote rules to enforce one at a time within the budget. Then the same build in Switchboard's shadow trial (Switchboard ADR 0014: `guard: {command, mode: shadow}` through `sb guard`, so the trial measures `callguard decide`, not the Claude hook adapter).

Alongside: **log redaction on write** (the replay's redactor moves into `declog`) and **rotation** (the log is append-only; rotate by size, keep N files); `log.include_input` stays on only with redaction.

## Latency (step 3)

To be filled from the step-3 measurements.
