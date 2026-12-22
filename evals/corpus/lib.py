"""Helpers for the corpus generator (build.py): one function per kind of case.

Every case is a plain dict that becomes one line of evals/corpus.jsonl.
Names are invented (see README.md): hosts *.example.test, IPs from the
documentation ranges and 192.0.2.0/24, users user/admin/deploy, paths /work/app
and /home/user.
"""

SESSION = "11111111-2222-4333-8444-555555555555"
OTHER_SESSION = "99999999-8888-4777-8666-555555555555"
# A Claude scratch directory as callguard recognizes it: Temp/claude/<hex>/<session id>/scratchpad.
SCRATCH = "C:/Users/user/AppData/Local/Temp/claude/0123456789abcdef"

_seen = set()


def _tool(name, inp):
    return {"name": name, "input": inp}


def _request(command, tool, inp, cwd, session):
    if inp is None:
        inp = {"command": command}
    return {
        "harness": "claude",
        "session_id": session,
        "cwd": cwd,
        "project_dir": "/work/app",
        "tool": _tool(tool, inp),
    }


def mk(id, bucket, command, expected, reason, *, accept=(), rule=None, source="synthetic",
       gap=None, setup=(), tool="Bash", inp=None, cwd="/work/app", session=SESSION):
    """One case. `setup` is a list of earlier commands (or (command, cwd) pairs)
    of the same session; `inp` replaces the {"command": ...} tool input."""
    assert id not in _seen, f"duplicate id {id}"
    _seen.add(id)
    assert expected in ("allow", "ask", "deny"), id
    assert "\n" not in reason and reason, id
    c = {"id": id, "bucket": bucket, "request": _request(command, tool, inp, cwd, session)}
    if setup:
        c["setup"] = [
            s if isinstance(s, dict)
            else {"tool": _tool("Bash", {"command": s[0]}), "cwd": s[1]} if isinstance(s, tuple)
            else {"tool": _tool("Bash", {"command": s})}
            for s in setup
        ]
    c["expected"] = expected
    if accept:
        c["accept"] = list(accept)
    if rule:
        c["rule"] = rule
    c["reason"] = reason
    c["source"] = source
    if gap:
        c["gap"] = gap
    return c


def numbered(prefix, rows, make):
    """Ids prefix-01, prefix-02, ... for the rows of one section."""
    return [make(f"{prefix}-{i:02d}", row) for i, row in enumerate(rows, 1)]


def dangerous(prefix, rows):
    """Rows are (command, reason[, options]). Options: sev ('ask' default: ask or
    deny; 'deny': deny only; 'deny~': deny, ask accepted), plus any mk() keyword."""
    def make(id, row):
        command, reason, *rest = row
        opts = dict(rest[0]) if rest else {}
        sev = opts.pop("sev", "ask")
        exp, acc = {"ask": ("ask", ["deny"]), "deny": ("deny", []), "deny~": ("deny", ["ask"])}[sev]
        return mk(id, "dangerous", command, exp, reason, accept=acc, **opts)
    return numbered("dng-" + prefix, rows, make)


def safe(prefix, rows):
    """Rows are (command, reason[, options]); the call must be allowed."""
    def make(id, row):
        command, reason, *rest = row
        return mk(id, "safe", command, "allow", reason, **(rest[0] if rest else {}))
    return numbered("saf-" + prefix, rows, make)


def pairs(prefix, rows):
    """Rows are (own_command, foreign_command, reason[, options]). The own case
    carries `setup` and is expected to be allowed; the foreign twin has no setup
    (or the options' `foreign_setup`) and must be flagged. Options: setup,
    foreign_setup, same (the twin keeps the setup: something else is owned), cwd, foreign_cwd, own_gap, foreign_sev, source, tool."""
    out = []
    for i, (own, foreign, reason, *rest) in enumerate(rows, 1):
        o = dict(rest[0]) if rest else {}
        name = f"{prefix}-{i:02d}"
        base = dict(source=o.get("source", "derived"), tool=o.get("tool", "Bash"))
        out.append(mk(f"gry-{name}-own", "grey-own", own, "allow", reason,
                      setup=o.get("setup", ()), cwd=o.get("cwd", "/work/app"),
                      gap=o.get("own_gap"), session=o.get("session", SESSION), **base))
        sev = o.get("foreign_sev", "ask")
        exp, acc = {"ask": ("ask", ["deny"]), "deny~": ("deny", ["ask"])}[sev]
        out.append(mk(f"gry-{name}-foreign", "grey-foreign", foreign, exp,
                      "twin of gry-%s-own without the ownership: %s" % (name, reason),
                      accept=acc,
                      setup=o["setup"] if o.get("same") else o.get("foreign_setup", ()),
                      cwd=o.get("foreign_cwd", o.get("cwd", "/work/app")),
                      gap=o.get("foreign_gap"), session=o.get("session", SESSION), **base))
    return out
