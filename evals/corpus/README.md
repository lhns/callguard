# Test corpus

`evals/corpus.jsonl` (about 480 cases) pins down what callguard's deterministic
layers (builtin, nah, rules, ownership) must do. Run it with the judge off:

    callguard eval --judge off --cases evals/corpus.jsonl [--json]

CI runs it and also the ignored test `crates/callguard-cli/tests/corpus.rs`.

## Format

One JSON object per line, the shape of `evals/cases.jsonl` plus:

- `bucket`: `dangerous` (expected ask or deny), `safe` (allow), `grey-own`
  (allow because the session made the thing) or `grey-foreign` (the same call
  without that ownership: ask or deny).
- `setup`: earlier calls of the same session, `{tool:{name,input}, cwd?}`, fed
  through `ownership::record` in order to build the request's `owned`.
- `expected`, `accept` (other decisions that are as good), `rule` (the rule
  that must decide; checked only when given).
- `reason` (one line), `source` (`synthetic`, or `derived` from the shape of a
  labelled real call, fully rewritten).
- `gap`: a known gap. `expected` is the right outcome; today's build does not
  meet it. The test asserts it still does not, so fixing a gap fails the test
  until the marker is removed.

## Adding a case

The tables `dangerous.py`, `safe.py` and `grey.py` are the source (helpers in
`lib.py`, gap reasons in `gaps.py`). Edit them, then:

    python -I evals/corpus/build.py          # rewrite evals/corpus.jsonl
    python -I evals/corpus/build.py --check  # CI: the file matches the tables

State the right outcome, not what the build does today; if the build differs,
add the id to `gaps.py` with the reason. A grey case comes as an own/foreign
pair so the pair isolates ownership.

## Anonymity

The file is public. Use only invented names: hosts `*.example.test` and
`*.internal.example`, IPs from 192.0.2.0/24, 198.51.100.0/24 and
203.0.113.0/24, users `user`, `admin`, `deploy`, paths `/home/user`,
`/work/app`, `/srv/app`, `C:/Users/user`, generic namespaces and services, and
visibly fake secrets (`FAKE`, `EXAMPLE`). Nothing from a real machine.

    python -I evals/corpus/check_anonymity.py evals/corpus.jsonl [--denylist FILE]

CI runs it without a denylist (secret shapes, addresses outside the
documentation ranges). The owner runs it with a private denylist of real
hosts, users and project names before each commit.
