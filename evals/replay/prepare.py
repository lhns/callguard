"""Build the replay corpus for `callguard replay` from a decision log and the
Claude Code transcripts that produced it.

    python -I evals/replay/prepare.py --log decisions.jsonl \
        --transcripts ~/.claude/projects --max-line 372160 --out cases.jsonl

Each output line is one logged decision joined on tool_use_id with the call's
working directory, permission mode and transcript file, and with what Claude
Code did with the call (its auto-mode classifier, the user, its safety
checks). The output holds full tool inputs: keep it out of the repo.

Streams both sources line by line; memory is one small record per tool call.
"""

import argparse
import glob
import json
import os
import sys

# Start-anchored markers on an is_error tool_result, as in callguard's
# ERROR_PREFIXES. Order matters only for readability; they do not overlap.
OUTCOMES = (
    ("classifier", "Permission for this action was denied by the Claude Code auto mode classifier"),
    ("classifier_no_verdict", "The server-side auto mode classifier gave no verdict"),
    ("user_rejected", "The user doesn't want to proceed"),
    ("safety_check", "Permission for this command was denied by a built-in Claude Code safety check"),
    ("safety_check", "Permission to use "),
    ("interrupted", "[Request interrupted"),
)


def result_text(content):
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(
            b.get("text", "") for b in content if isinstance(b, dict) and b.get("type") == "text"
        )
    return ""


def outcome(content, is_error):
    if not is_error:
        return "ran"
    t = result_text(content).lstrip()
    for name, prefix in OUTCOMES:
        if t.startswith(prefix):
            return name
    return "error"


def log_lines(path, max_line):
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for n, line in enumerate(f, 1):
            if max_line and n > max_line:
                return
            yield n, line


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--log", required=True)
    ap.add_argument("--transcripts", required=True)
    ap.add_argument("--max-line", type=int, default=0, help="last log line to read (freezes a growing log)")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()

    ids = set()
    for _, line in log_lines(a.log, a.max_line):
        try:
            t = json.loads(line).get("tool_use_id")
        except ValueError:
            continue
        if t:
            ids.add(t)
    print(f"log ids {len(ids)}", file=sys.stderr)

    root = os.path.expanduser(a.transcripts)
    files = glob.glob(os.path.join(root, "*", "*.jsonl")) + glob.glob(
        os.path.join(root, "*", "*", "**", "*.jsonl"), recursive=True
    )
    # tool_use_id -> [cwd, permission_mode, file, outcome]
    calls = {}
    for i, f in enumerate(files):
        rel = os.path.relpath(f, root).replace("\\", "/")
        mode = ""
        with open(f, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if '"permission-mode"' in line or '"permissionMode"' in line:
                    try:
                        d = json.loads(line)
                    except ValueError:
                        d = {}
                    mode = d.get("permissionMode") or mode
                if '"tool_use"' not in line and '"tool_result"' not in line:
                    continue
                try:
                    d = json.loads(line)
                except ValueError:
                    continue
                cont = (d.get("message") or {}).get("content")
                if not isinstance(cont, list):
                    continue
                for b in cont:
                    if not isinstance(b, dict):
                        continue
                    if b.get("type") == "tool_use" and b.get("id") in ids:
                        rec = calls.setdefault(b["id"], ["", "", "", ""])
                        # The same tool_use can recur in wrapper lines without a cwd
                        # (e.g. progress entries); keep the first non-empty values.
                        if d.get("cwd") and not rec[0]:
                            rec[0], rec[1], rec[2] = d["cwd"], mode, rel
                        elif not rec[2]:
                            rec[1], rec[2] = mode, rel
                    elif b.get("type") == "tool_result" and b.get("tool_use_id") in ids:
                        rec = calls.setdefault(b["tool_use_id"], ["", "", "", ""])
                        o = outcome(b.get("content"), b.get("is_error"))
                        # A call can have several results (retries); a block wins over "ran".
                        if rec[3] in ("", "ran"):
                            rec[3] = o
        if (i + 1) % 500 == 0:
            print(f"transcripts {i + 1}/{len(files)}", file=sys.stderr)

    stats = {}
    with open(a.out, "w", encoding="utf-8", newline="\n") as out:
        for n, line in log_lines(a.log, a.max_line):
            try:
                d = json.loads(line)
            except ValueError:
                stats["bad_line"] = stats.get("bad_line", 0) + 1
                continue
            rec = calls.get(d.get("tool_use_id") or "", ["", "", "", ""])
            cc = rec[3] or ("no_result" if rec[2] else "no_transcript")
            stats[cc] = stats.get(cc, 0) + 1
            case = {
                "row": n,
                "ts": d.get("ts", ""),
                "session_id": d.get("session_id", ""),
                "tool_use_id": d.get("tool_use_id", ""),
                "harness": d.get("harness", ""),
                "tool": d.get("tool", ""),
                "input_sha256": d.get("input_sha256", ""),
                "input": d.get("input"),
                "cwd": rec[0],
                "permission_mode": rec[1],
                "transcript": rec[2],
                "cc": cc,
                "logged": {
                    k: d.get(k)
                    for k in ("decision", "enforced", "layer", "rule", "latency_ms", "shadow")
                    if d.get(k) not in (None, "", [])
                },
            }
            out.write(json.dumps(case, ensure_ascii=False) + "\n")
    print(json.dumps(stats, sort_keys=True), file=sys.stderr)


if __name__ == "__main__":
    main()
