# 0011 Enforcement per rule, and what each hook answer does

Status: Accepted (2026-12-21)

## Context
Forty-one days of shadow mode showed the layers raise far more false alarms than Claude Code's own auto-mode classifier (1.22 blocks per 1,000 calls, about 1.07 of them false), and the judge's confidence does not separate right from wrong verdicts. A layer-wide switch (`mode`, `nah.mode`, `llm.mode`) cannot enforce the few rules that are good enough while the rest stay in shadow. Claude Code's documented hook semantics (read 2026-12-21) also bound what enforcing can mean: a hook `allow` never overrides the user's deny or ask rules; exit 2 blocks; any other exit, a crash, a missing executable, invalid output or a timeout lets the call proceed unless the hook's failure blocks (`onFailure: "block"`); an `async: true` hook can neither block nor decide.

## Decision
- **Per-rule enforcement.** The system layer may list rule ids in `enforce` (builtin ids, default and policy rule ids, `nah:<guard>`). With `mode: "shadow"`, a listed rule's deny or ask is enforced and everything else stays in shadow. Lower layers cannot add to the list (it loosens nothing, but it is the owner's promotion decision).
- **Promotion bar.** A rule is listed only when, on replay of the decision log, the listed rules together stay within one shared false-alarm budget (the classifier's false alarms per 1,000 calls on the same calls) and still catch their cases in the seeded eval set. Labels come from two independent blind labellers with adjudication; a split row counts as unclear, and unclear counts against the rule.
- **Answers.** callguard emits only `ask` and `deny` in `permission_mode: auto` (as before), so Claude Code's classifier still sees every call callguard does not stop. The judge stays advisory (shadow) until it meets the same bar on replay; its confidence is not used as a threshold.
- **Failures.** Attended: the fail-safe answer is `ask`; unattended: `deny`. In shadow, and for rules not listed, nothing is emitted. A hook that crashes or times out lets the call proceed unless `onFailure: "block"` is set, so enforcing requires a synchronous hook with `onFailure: "block"`; with `async: true` nothing callguard says takes effect, whatever the policy.
- **nah in the hook process.** `nah.engine: "inprocess"` (system layer; default `child`) runs nah on its 64 MiB thread inside the hook process, within the call's deadline: on a timeout the hook answers without nah (no parse) and leaves the thread to die with the process. It saves the second process start (about 0.1 s). What it gives up from ADR 0007: a stack overflow or a runaway allocation in nah ends the hook itself, and the 512 MiB cap does not apply. That is acceptable only where the harness blocks a call when the hook dies: Claude Code does with `onFailure: "block"`; without it the call runs. `child` stays the default and the choice for hosts without such a setting. ADR 0007's other decisions stand.
- **Break-glass.** The owner removes the callguard entries from `~/.claude/settings.json` (Claude Code reloads it in running sessions), or restores the previous binary (`callguard.prev.exe`) and the policy backup.

## Consequences
- Promotion is a one-line, reversible policy change per rule, decided on replay numbers.
- Making the hook synchronous is a separate owner decision: it adds callguard's wall time (about 0.1-0.15 s per call after the latency work) to every tool call, and only then do listed rules block.
- The decision log records whether each verdict was enforced, so the false alarms of enforced rules can be audited after the fact.
- A rule id in `enforce` that names no rule is a warning and does nothing; `nah:<guard>` is taken as written, since nah's guard names are not known to the policy loader.
- The log redacts secrets in the input and the reason when `log.include_input` is on, and rotates at `log.max_bytes` (default 64 MiB), keeping `log.keep` (default 4) files; the deny-streak reader reads only the current file.
