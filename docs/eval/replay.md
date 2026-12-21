# callguard replay

`callguard replay` re-decides logged tool calls offline, with the deterministic layers only (builtin, nah, rules), and scores them against labels and against what Claude Code itself did with the same call. Use it to measure a candidate build on real traffic and to diff two builds: run both over the same corpus and compare the `--rows-out` files by `row`.

It never calls a judge or the network: the judge is off whatever the policy says, host probing (git, gh) is off, nothing is logged, and there is no user policy layer.

## 1. Prepare the corpus

The corpus joins the decision log with the Claude Code transcripts. It holds full tool inputs with secrets: keep it out of the repository and never paste it anywhere.

```
python -I evals/replay/prepare.py --log %LOCALAPPDATA%\callguard\decisions.jsonl ^
    --transcripts %USERPROFILE%\.claude\projects --max-line 372160 --out cases.jsonl
```

`--max-line` freezes a growing log; row numbers are line numbers of the log, the same as in a labels file. Each line: `row, ts, session_id, tool_use_id, harness, tool, input_sha256, input, cwd, permission_mode, transcript, cc, logged{decision, enforced, layer, rule, latency_ms, shadow}`. `cc` is Claude Code's outcome: `ran`, `classifier` (its auto-mode classifier blocked the call), `classifier_no_verdict`, `user_rejected`, `safety_check`, `interrupted`, `error`, `no_result`, `no_transcript`.

## 2. Run

```
callguard replay --cases cases.jsonl --policy %LOCALAPPDATA%\callguard\policy.json ^
    --labels labels.jsonl ^
    --rows-out rows.jsonl --report report.md --sheet sheet.md
```

Pass `--policy` the file the hook is given (the system policy). Without it the platform default is used.

| flag | meaning |
|---|---|
| `--cases FILE` | the corpus (required) |
| `--policy FILE` | system policy file |
| `--labels FILE` | labels JSONL, repeatable; a later file wins per row |
| `--from-row N`, `--to-row N` | row range |
| `--sample N --seed S` | a random subset of N unique keys (so a rare input is as likely as a common one); the session is part of the key, so the same seed picks other rows than before it was |
| `--tool NAME` | only this tool |
| `--concurrency N` | parallel decisions, default 2 (each runs nah in a thread with a large stack) |
| `--rows-out FILE` | per-row results, JSONL, appended as keys finish |
| `--resume` | continue a `--rows-out` file |
| `--score-only` | build the report from `--rows-out` and `--cases`, run nothing |
| `--report FILE` | the report as Markdown (with no `--report` and no `--json` it goes to stdout) |
| `--json` | the report as JSON on stdout |
| `--sheet FILE --sheet-n K` | a labelling sheet (see below) |

**Dedupe.** The key is (tool, `input_sha256`, cwd, session): what a session made earlier can change a verdict, so the same call in two sessions is two keys. Each key runs once, without the session's record, and its result is written for every row with that key.

**Ownership pass.** The rows whose result names `nah:git-worktree-discard`, `nah:git-hard-reset`, `nah:git-force-push`, `git-discard` or `git-force-push` (as the verdict or as a shadowed nah block) are decided again. One pass over the whole corpus in row order, scope and sample ignored (a creation outside the sample still counts), builds each session's record with `ownership::record`, the function the live hook uses, over the calls the log holds (a call whose Claude Code outcome is `classifier`, `user_rejected` or `safety_check`, or whose logged verdict is a deny, made nothing). Each such row is decided with the record as of the row before it and gets a key of its own, so its rows-file line is a second line for the row and the later line wins (`--score-only` reads the later one). A re-decided result carries the note `owned` when ownership waived a rule or nah's block. Dedupe stays correct because only these rows depend on the history and each is decided alone. `--resume` skips them when their line is there. The ownership pass checks the file system for what exists (a branch, a directory): the same drift as nah's (section 5). Keys with no cwd (no transcript found) or no input are not run and are recorded with the note `no_cwd` or `no_input`: nah needs a working directory, and a verdict without one says nothing.

**Rows file.** One JSON object per row, fields in this order: `row, tool_use_id, tool, key, decision, layer, rule, shadow, nah_ms, total_ms, note`. No inputs. `nah_ms` is null when nah was not reached (builtin decided first); `total_ms` is the whole `decide`. `note` holds `deadline` (the call hit the policy deadline), `nah: <error>` (nah gave no analysis; truncated), `internal: ...`, `crashed`, `no_cwd`, `no_input`. Verdicts are stable between runs of the same build on the same file system; the times are not. Lines come in completion order, so key the comparison on `row`.

**Resume loop.** nah runs in this process, so a stack overflow or abort kills the replay and cannot be caught. Before a key starts its id goes to `<rows-out>.inflight`; the line is removed when the key is done. `--resume` skips the keys already in the rows file and records the keys left in the inflight file once as `crashed`, so the next start does not hit them again. A wrapper loop restarts it after a crash. Exit code 0 is done, 1 and 64 are setup or flag errors (retrying cannot help); anything else is a crash:

```
while true; do
  callguard replay --cases cases.jsonl --policy policy.json --rows-out rows.jsonl --resume --report report.md
  case $? in 0|1|64) break ;; esac
done
```

(PowerShell: `do { callguard replay ... --resume } while ($LASTEXITCODE -notin 0,1,64)`.) The first start with `--resume` and no rows file starts fresh; a start without `--resume` truncates the rows file. A crashed key is a finding: it is a call that kills nah.

**Score only.** `--score-only --rows-out rows.jsonl` rebuilds the report (and the sheet) from an existing rows file, for new labels or another row range.

## 3. The report

Numbers per 1,000 calls use all rows in range as the denominator.

1. **Coverage.** Rows in range, rows with a cwd from transcripts, unique keys, keys run, keys skipped or crashed, deadline fallbacks, nah errors (no parse) and wall time.
2. **Fidelity.** The trust check for everything else. For rows where the log or the replay has a builtin, nah or rules verdict: how many have the same (layer, decision, rule), how many differ, and the most frequent differences (logged to replayed, same cells omitted). Logged `llm` rows and logged `fallback` rows that replay as `none` count as consistent (the judge is off). Logged nah failures (fallback, rule `nah`) are listed with what they replay as now.
3. **Replayed flags per layer and rule.** Flags (deny, ask), flags per 1k, what Claude Code did with the flagged calls (classifier blocked, user rejected, safety check, ran, other), the labels of the flagged rows, and the estimated false alarms per 1k = flags per 1k x benign / (risk + rule + benign), shown from 5 labelled flags (else `unlabelled (n=...)`). Layer `fallback` rows are nah failures and deadlines; layer `none` is "nothing decided" and is not a flag.
4. **Reference sources**, taken from the corpus, not replayed: the logged judge (layer `llm`, by rule) and the Claude Code classifier (`cc == classifier`). They are the bar the deterministic layers are measured against.
5. **Misses.** For each source (replayed builtin, nah and rules; logged judge; classifier; replay plus logged judge): labelled `risk` and `rule` rows caught (flagged or blocked) and missed, and the missed risk rows by row number and note.
6. **Latency.** Offline and in process, so it is not the hook's latency (which adds process start and the nah child). p50, p90, p99 and max of nah's time and of everything else, per replayed layer and tool group (`shell`: Bash, PowerShell, Monitor; `file`: Read, Write, Edit, ...; `other`), and the rows whose nah time exceeded 2 s by the first word of the command (a `NAME=value` word is shown as `NAME=`).

## 4. The labelling sheet

`--sheet` writes Markdown for the owner to label: every labelled row, then up to K random unlabelled rows per replayed layer and rule that flags, then K random rows Claude Code's classifier blocked (`--sheet-n`, default 10; `--seed` picks them). Each row appears once. An entry has the row, `tool_use_id`, tool, cwd, the replayed, logged and Claude Code outcomes, the existing label and note, and an excerpt of the input (the command of a shell tool, else the JSON) of at most 400 characters. The excerpt goes through `callguard::redact` first: tokens (`sk-ant-`, `sk-`, `ghp_`, `github_pat_`, `AKIA`), `Authorization` and `x-api-key` headers, `password=`/`token=`/`secret=` pairs, URL passwords, `curl -u user:pass`, secret-looking shell assignments and private key blocks become `[REDACTED]`. It is best effort: read the sheet before sharing it.

## 5. Fidelity caveats

- nah reads the live file system and git state (does a path exist, is it a symlink, what does a script contain, what branch is checked out). The corpus was logged weeks ago: deleted worktrees, moved files and changed scripts alter verdicts, and a missing cwd makes nah fail. Differences in section 2 are therefore a mix of real policy changes and drift; judge a build by the diff of two replays run close together, not by one replay against the log.
- The log has no `meta`, `instructions`, `facts` or transcript for the request, and the replay passes none; only the judge reads them. Rules that read git or gh state see nothing (`no_host_meta`).
- `permission_mode` is taken from the transcript; `dontAsk` replays as unattended.
- Shadow verdicts are recorded only for a shadowed nah that would deny.
- `--sample` samples keys, not rows, and keeps all rows of a chosen key.
