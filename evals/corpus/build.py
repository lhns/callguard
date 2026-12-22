"""Writes evals/corpus.jsonl from the case tables in this directory.

    python -I evals/corpus/build.py            # rewrite evals/corpus.jsonl
    python -I evals/corpus/build.py --check    # fail if the file is out of date

The tables (dangerous.py, safe.py, grey.py) are the source; the JSONL is what
`callguard eval` reads. Edit a table and rebuild, or edit the JSONL directly
and keep the tables in step; --check tells which drifted.
"""
import json
import os
import sys

# Bytecode caches record this machine's absolute paths: never write them.
sys.dont_write_bytecode = True

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import dangerous, gaps, grey, safe  # noqa: E402

OUT = os.path.join(HERE, "..", "corpus.jsonl")


def render():
    cases = dangerous.cases() + safe.cases() + grey.cases()
    for c in cases:
        if c["id"] in gaps.GAPS:
            assert "gap" not in c, c["id"]
            c["gap"] = gaps.GAPS[c["id"]]
            if c["id"] in gaps.WINDOWS_ONLY:
                c["gap_os"] = ["windows"]
            if c["id"] in getattr(gaps, "UNIX_ONLY", ()):
                c["gap_os"] = ["linux", "macos"]
    unknown = (set(gaps.GAPS) | gaps.WINDOWS_ONLY | gaps.UNIX_ONLY) - {c["id"] for c in cases}
    assert not unknown, f"gaps.py names unknown cases: {sorted(unknown)}"
    return "".join(json.dumps(c, ensure_ascii=True, separators=(",", ":")) + "\n" for c in cases)


def main():
    text = render()
    if "--check" in sys.argv:
        with open(OUT, encoding="utf-8", newline="") as f:
            if f.read() != text:
                sys.exit("evals/corpus.jsonl is out of date: run python -I evals/corpus/build.py")
        print("ok")
        return
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    print(f"{text.count(chr(10))} cases")


if __name__ == "__main__":
    main()
