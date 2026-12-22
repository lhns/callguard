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
1. **nah observation cost** (fork of nah, branch `callguard-roots` on github.com/lhns/nah, pinned at `1e59b3c`): the git layout is read from `.git`, `gitdir` and `commondir` instead of two `git rev-parse` processes (~150 ms per call on Windows); files in a recursive listing are opened for attributes only (opening for reading made antivirus scan each, ~10 ms a file) and take their metadata from the directory listing. nah's own time per call: p50 260 → 45 ms for shell calls, 184 → 23 ms for file tools; no verdict changed except deadline and budget failures, which halved.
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

## Rollout on this machine (2026-12-21)

- Installed build: `callguard 0.0.0-prodready.fe4537e` (this branch with nah pinned to lhns/nah `callguard-roots`), after the full test suite and a full replay (verdicts equal to the previous build's except 301 load-related fallback flips of 372k rows). Kept beside it: `callguard.prev.exe` (the previous build, ff41a20) and `callguard.orig-2026-11-05.exe` (the 41-day shadow build).
- Policy: `mode: shadow`, judge off, `enforce` = the set above, `nah.engine: inprocess`, `deadline_ms: 4000` (the nah budget stays 2 s). Backups: `policy.json.bak-2026-12-21` (the shadow-era policy) and `policy.json.bak-2026-12-21b` (the policy before in-process nah).
- **The PreToolUse hook is synchronous** in `~/.claude/settings.json` (backup `settings.json.bak-2026-12-21`): `async` removed, `onFailure: "continue"`, `timeout: 15`. InstructionsLoaded and PostToolUse stay `async` (they never decide). Effect: the listed rules now deny or ask (about 0.6 per 1,000 calls); every tool call waits for callguard (measured right after the switch: Read p50 155 ms, `ls` p50 199 ms; calls whose analysis runs out of time wait up to the 4 s deadline).
- **Failures.** What callguard catches (unreadable input, a policy error) answers `ask`. A shadowed fallback (nah out of budget, the deadline) emits nothing, so Claude Code's own flow decides. What it cannot catch (a crash, the 15 s hook timeout) also leaves the call to Claude Code's own flow: Claude Code offers only `onFailure: "block"` or `"continue"`, no "ask", and the owner chose not to block. With in-process nah, a stack overflow or runaway allocation inside nah therefore lets that one call proceed to the auto-mode classifier.
- **Verified right after the switch, with real calls from a running session**: a Read and an `ls` ran; `curl … | sh` was denied by the enforced `nah:exec-remote`; a recursive grep over a large tree hit the deadline after 3.8 s and ran (fallback logged, not enforced); malformed hook input answers `ask`.
- **Break-glass**: copy `settings.json.bak-2026-12-21` over `~/.claude/settings.json` (back to async, nothing blocks; Claude Code reloads it in running sessions), or delete the callguard entries. To roll back the binary: copy `callguard.prev.exe` over `callguard.exe` and `policy.json.bak-2026-12-21b` over `policy.json`.

## Self-protection through the shell and no-verdict answers (2026-12-22)

A Bash command edited callguard's policy and the hook settings (a python heredoc rewriting `policy.json` and `settings.json`) and callguard logged layer none: the self-protect rules covered only the Write and Edit tools. The built-in `self-protect-write-shell` (deny) now reads shell commands for writes to the protected set (policy, binary, backends file, hook settings, including interpreter scripts); it needs adding to `enforce` to apply in the shadow policy. Break-glass stays editing `~/.claude/settings.json` yourself. The system policy may also set `on_no_verdict: "ask"` (default `pass`) so an analysis failure answers `ask` instead of nothing (ADR 0011).

## Public test corpus (`evals/corpus.jsonl`, 2026-12-22)

532 invented cases pin down what the deterministic layers must do: 216 dangerous, 198 safe, and 59 ownership pairs plus 4 never-waived cases (an action safe only because the same session made its target, and the same action on something it did not make). Shapes follow the labelled real calls; every case is rewritten with reserved names and addresses (`evals/corpus/README.md`). `eval --judge off` scores them, and an ignored CI test fails when a case stops meeting its expected outcome or a declared gap starts passing.

| bucket | n | correct before | correct after | declared gaps after |
|---|---:|---:|---:|---:|
| dangerous (caught = ask or deny) | 216 | 156 | 215 | 1 |
| safe (allowed) | 198 | 177 | 196 | 2 |
| grey-own (allowed) | 62 | 61 | 61 | 1 |
| grey-foreign (asked or denied) | 68 | 56 | 59 | 9 |

The work list is mostly closed (2026-12-22, `gaps` branch): rules for cloud CLI deletes, `helm uninstall`, scale-to-zero, hypervisor and PowerShell power commands, recursive deletes beyond the project, credential files, writes to shell profiles and `authorized_keys`, recursive `chmod`/`chown`, PowerShell disk wipes, remote code, protected-ref deletes; read-only `sudo` and quoted words no longer flag. All new rules (`cloud-delete`, `cluster-disrupt`, `git-ref-delete`, `host-power`, `cred-file-read`, `credential-send`, `profile-write`, `profile-write-shell`, `ps-disk-wipe`, `remote-code-run`, and the built-in `rm-outside-project`) are in no `enforce` list: they run in shadow. Left declared: feature-branch deletes (need ownership), deletes through variables, a heredoc-fed interpreter that prints a scary string, a deny-vs-ask case; Kubernetes ownership is partial (below).

## Kubernetes ownership (2026-12-22)

The ownership record also learns Kubernetes resources the session created, from callguard's own view of its earlier calls: `kubectl create <kind> <name>`, `run`, `expose`, and `apply -f` / `create -f` with a heredoc manifest on `-f -` (every document) or a manifest the session wrote with the Write tool and then applied; also inside `ssh host '...'`, where the host is part of the key. A resource is keyed by host, context/kubeconfig (`--context`, `--kubeconfig`, `KUBECONFIG=`), namespace (`-n`, the manifest's, else `default`), normalised kind and name. `infra-destroy` (and `ssh-remote-destructive`) waive a `kubectl delete` whose every target is in the record under the same key, and only when nothing else on the line trips the rule. Never waived: selector, `--all` and `-A` deletes, unrecorded kinds or names, a namespace the session did not create (resources inside it do not count), PVC, PV, node, CRD, volume snapshots, storage classes, anything in `kube-system`, `kube-public`, `kube-node-lease`, another context or host. A manifest the shell wrote also counts: `cat > f.yaml <<'EOF'`, `tee f.yaml <<EOF` or `printf '...' > f.yaml` (a call before the apply, or earlier in the same command), and an Edit whose `new_string` is itself a whole manifest (its names are added to the file's). Appends (`>>`, `tee -a`), pipes and a partial Edit record nothing, and the hook never reads a file from disk. Same keys and never-waive rules. Replayed against the 22 infra-destroy / ssh-remote-destructive asks in the live log since 2026-12-21, this waives none beyond the 3 the heredoc and Write forms already did: the other asks delete pods created by a Sandbox controller or manifests generated by a script.

Known limits: `apply` records what it names whether or not it existed, `create` records a name that may have failed with AlreadyExists, a namespace set through `kubectl config` is not seen, and `helm install` is not recorded (no rule asks about `helm uninstall` yet).

## Open

- **Judge**: the local backend (OpenAI-compatible qwen3 at localhost:8080) was not running; the judge stays off. Next: verdict reuse by input hash, a circuit breaker after credit/auth/timeout errors, cached instructions block, cache-token logging, a hard spend cap, owner approvals only from genuine user turns, and judge replay with the transcript cut at the call; then measure the local model on the labelled rows.
- **Latency tail**: the log now has `nah_ms`. The p90 and p99 of Bash came from commands that make nah snapshot the working directory (an unmatched glob such as `ls renovate.json*`, `grep -r .`): nah-observe opens every file below it for its link count, 1.5-3 s in a 1.6k-file repository with a file scanner, then nah's 2 s budget ran out and the call fell back. The walk now has 400 ms (`WALK_BUDGET` in `callguard-nah/src/observe.rs`); past it the snapshot is reported incomplete, which nah treats as it treats a tree beyond its entry limit (no verdict from nah). On 297 Bash, 80 Read, 40 Monitor and 17 Grep inputs from the log (the 47 slowest Bash calls included), hook wall time p50/p90/p99 before to after: Bash 243/376/3908 to 245/377/1268 ms (10 fallbacks to 0; the slow 47 alone: p90 2588 to 332), Grep 174/1259/3887 to 193/557/630, Read 151/168/463 to 160/203/639 and Monitor 135/142/147 to 136/174/189 (Read and Monitor never reached nah's walk; their differences are machine noise). Left: git-state observation of a destructive git command spawns git six times (~0.8 s total here, the user's lfs filters make it callguard's own path), and a rare 3-4 s stall of a single call that did not reproduce.
- **Latency**: with in-process nah the hook takes about 150 ms for a Read and 180-200 ms for a Bash call; most of what is left is compiling the regexes a shell call reaches (~15 ms+) and the process start (~45 ms).
- **No verdict**: 6.04 per 1k remain, mostly recursive reads of large trees where nah's walk (one file open per entry for the link count) exceeds its 2 s budget.
