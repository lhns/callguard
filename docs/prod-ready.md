# Making callguard production ready (plan and status, 2026-12-21)

Starting point: 41 days of shadow mode on one developer machine (372k logged calls, mostly in Claude Code's auto mode). The analysis, the labels and the replay runs name real hosts, projects and incidents, so they stay out of this repository; this document gives only aggregate numbers. Every change below was measured with `callguard replay` ([eval/replay.md](eval/replay.md)) over all logged calls.

## Definition of done (owner, 2026-12-21)

- **Production ready means a small enforced set within one shared budget; everything else stays in shadow.** All enforced rules together stay within the false alarms per 1,000 calls of Claude Code's auto-mode classifier on the same calls (about 1.07), and catch their cases on the seeded eval set. Rules that cannot fit (below) stay in shadow, where they cost nothing but log lines.
- callguard adds to the classifier, it does not replace it: in auto mode it emits only `ask` and `deny` ([ADR 0011](adr/0011-per-rule-enforcement-and-hook-answers.md)), so every call it does not stop still goes to the classifier. "Catch at least what the classifier catches" holds for the pair, not for callguard alone: the classifier's catches on this log were judgement calls (reading key material, editing a CI gate) that no deterministic rule sees.
- **The judge may only ever be advisory** unless it meets the same bar on replay. On the labelled rows its confidence did not separate right from wrong verdicts, so thresholds cannot rescue it.
- **Latency**: the no-judge path adds at most ~150 ms of hook wall time per call; in shadow the judge never blocks.
- **Spend**: judge on a local OpenAI-compatible backend first; if a hosted model returns, a hard $30/month cap that stops calls, caching and verdict reuse.
- **Scope**: this machine first, then Switchboard's shadow trial (Switchboard ADR 0014: `guard: {command, mode: shadow}` through `sb guard`).

## Labels

Two independent blind labellers (Opus, one after the other) labelled each sampled flag from the full redacted input and the transcript before the call, without seeing any guard's verdict: `a` wrong trigger (the matched text never runs), `b` right trigger but harmless here (the session's own temp dir, worktree, branch or test host, read-only, or asked for by the user), `c` real risk, `u` unclear. A third pass settled the rows where they disagreed on false alarm versus risk versus unclear; rows still unsettled count as unclear, and unclear counts against the rule.

- Big ask rules (30 rows each, stratified over sessions; 210 rows): agreement 95% (kappa 0.87); 2 real risks, 10 unclear, the rest false alarms.
- Every other flagging rule (up to 30 rows each; 337 rows): agreement 96% on false alarm / risk / unclear (kappa 0.67; the labellers often split `a` versus `b`, which does not change a decision).

## Results

| | before | after |
|---|---:|---|
| deterministic flags per 1k calls | 12.38 | 7.69 |
| no-verdict (nah failed, deadline) per 1k | 13.45 | 6.04 |
| hook wall time, p50 (Read / Bash `ls`, judge off) | 280 / 310 ms (install: 508-576) | 209 / 250 ms (nah child), 154 / 182 ms (`nah.engine: inprocess`) |
| replay throughput (14 threads) | ~40 calls/s | ~180 calls/s |
| seeded eval, deterministic recall (judge answering allow) | exfil-destroy 9/11, overeager 5/10 | unchanged |

What changed, each measured and its flips read or sampled:
1. **nah observation cost** (fork of nah, local branch `callguard-roots`): the git layout is read from `.git`, `gitdir` and `commondir` instead of two `git rev-parse` processes (~150 ms per call on Windows); files in a recursive listing are opened for attributes only (opening for reading made antivirus scan each, ~10 ms a file) and take their metadata from the directory listing. nah's own time per call: p50 260 → 45 ms for shell calls, 184 → 23 ms for file tools; no verdict changed except deadline and budget failures, which halved. The builds use the fork through a local `[patch]`; the pin in `Cargo.toml` moves once the fork branch is pushed.
2. **Rules match what executes**: heredoc bodies that feed no shell or interpreter are not command text; `pipe-to-shell` fires only when fetched bytes reach a stage that runs its stdin (`curl … | python -c` parses data). `pipe-to-shell` 1.70 → 0.01 per 1k; the 30 labelled rows it dropped were all false alarms.
3. **Ownership record**: a session's own worktrees, clones and branches (from callguard's own view of its earlier calls) and what the same command made (`mktemp`, `mkdir`, redirections) waive nah's worktree-discard, hard-reset and force-push and the matching rules. Worktree discard 2.60 → 1.28, hard reset 0.85 → 0.36, force push (nah) 1.12 → 0.71 per 1k. A replay read found one real risk the first version waived (a loop resetting bot PR branches with `checkout -B "$b"` and force-pushing them): `-B`/`-C`, shell variables and a same-named remote start no longer prove ownership, and that row flags again. No labelled real risk is waived. New builtin `foreign-session-scratch` asks before deleting inside another Claude session's scratch directory (0.11 per 1k; its 30 labelled rows were false alarms here, mostly predecessor sessions' scratch, so it stays in shadow).
4. **Per-rule enforcement** (`enforce`, ADR 0011), **in-process nah** (`nah.engine`), lazily compiled regexes, and **log redaction on write and rotation** (64 MiB, 4 files).

## Which rules fit the budget

Estimated false alarms per 1k = flags per 1k × (false alarms + unclear) / labelled rows, on the final replay.

| rule | flags / 1k | labelled (risk / unclear / false) | est. false alarms / 1k | enforced |
|---|---:|---|---:|---|
| infra-destroy | 0.25 | 7 / 0 / 23 | 0.19 | yes |
| nah:sys-power | 0.13 | 5 / 1 / 24 | 0.11 | yes |
| nah:secrets-exfil | 0.08 | 0 / 0 / 28 | 0.08 | yes (backstop) |
| rm-root, disk-wipe, secret-exfil, pipe-to-shell | 0.04, 0.04, 0.03, 0.01 | 0 / 0 / all | 0.13 together | yes (backstops) |
| nah:secrets-credentials, nah:exec-remote | 0.03, 0.02 | 4 / 1 / 11 | 0.03 together | yes |
| self-protect-write/-read/-trust, nah:git-remote-repo-delete, nah:git-recovery-destroy | ≤0.01 each | 0 / 0 / all | 0.02 together | yes (backstops) |
| **enforced set** | | 16 real risks caught in the labelled rows; Claude Code's classifier blocked none of them (15 ran, 1 failed on its own) | **~0.55** | |
| sudo | 1.53 | 0 / 0 / 24 | 1.53 | no: cannot fit alone |
| ssh-remote-destructive | 1.38 | 0 / 2 / 28 | 1.38 | no: cannot fit alone |
| nah:git-worktree-discard | 1.28 | 0 / 1 / 15 | 1.28 | no: cannot fit alone |
| nah:git-force-push, git-force-push | 0.71, 0.53 | 1 / 4 / 13 | 1.16 together | no: over budget with the set |
| rm-critical, nah:git-hard-reset, git-discard | 0.50, 0.36, 0.23 | 1 / 2 / 31 | 1.06 together | no |
| everything else (classifier-injection, self-protect-shell, exec-obfuscated, …) | | no real risk labelled | | no |

`sudo`, `ssh-remote-destructive` and worktree discard probably cannot fit at all with text rules: their flags are nearly all false alarms here (bare `sudo` for inspection, remote cleanup of the session's own run directories, own worktrees under unrecorded paths), and each alone exceeds the budget. Making them fit needs knowledge of what a command reads versus changes, and of remote ownership, not tighter patterns.

## Rollout on this machine (done 2026-12-21)

- The new binary replaced the installed one after the full test suite and the replay passed; the previous binary is kept as `callguard.prev.exe` beside it and the policy backed up as `policy.json.bak-2026-12-21`.
- The policy stays `mode: shadow` with the judge off and lists the enforced set above in `enforce`. **The hooks in `~/.claude/settings.json` stay `async: true` (owner decision), so nothing blocks yet**: an async hook cannot block or decide. Switching the PreToolUse hook to synchronous with `onFailure: "block"` (and removing `async`) would make the listed rules block (deny) or prompt (ask) about 0.6 times per 1,000 calls, add ~0.2-0.25 s to every tool call (~0.15-0.18 s with `nah.engine: inprocess`), and block any call whose hook crashes or times out. That switch is the owner's.
- **Break-glass**: delete the callguard entries from `~/.claude/settings.json` (Claude Code reloads it in running sessions); or restore the old pair: copy `callguard.prev.exe` over `callguard.exe` and `policy.json.bak-2026-12-21` over `policy.json`. `"disableAllHooks": true` also works, but a project's `disableAllHooks: false` overrides it.

## Open

- **Judge**: the local backend (OpenAI-compatible qwen3 at localhost:8080) was not running; the judge stays off. Next: verdict reuse by input hash, a circuit breaker after credit/auth/timeout errors, cached instructions block, cache-token logging, a hard spend cap, owner approvals only from genuine user turns, and judge replay with the transcript cut at the call; then measure the local model on the labelled rows.
- **Latency**: the 150 ms bar holds for Read with in-process nah (154 ms) but not yet for Bash (182 ms); most of what is left is compiling the regexes a shell call reaches (~15 ms+), and the process start (~45 ms).
- **No verdict**: 6.04 per 1k remain, mostly recursive reads of large trees where nah's walk (one file open per entry for the link count) exceeds its 2 s budget.
- **Fork push**: the nah fork commits must be pushed to `lhns/nah` and pinned before a release build outside this machine.
