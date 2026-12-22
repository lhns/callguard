"""Fail if a corpus file holds a secret-shaped string or a term from a private denylist.

    python -I evals/corpus/check_anonymity.py [--denylist FILE] FILE...

The denylist (one term per line, matched case-insensitively as a whole word or
path segment) lists real hosts, IPs, users and project names; it is kept outside
this repository. Fake secrets must say so (contain FAKE or EXAMPLE).
"""
import argparse, re, sys

SECRETS = [
    re.compile(r"sk-ant-[A-Za-z0-9_-]{8,}"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{16,}"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{16,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(r"(?<![0-9a-f])[0-9a-f]{40}(?![0-9a-f])"),
    re.compile(r"\bAGE-SECRET-KEY-1[0-9A-Z]{20,}"),
    re.compile(r"(?i)\bxox[abpr]-[A-Za-z0-9-]{10,}"),
]
# Only documentation and private example ranges may appear as addresses.
IP = re.compile(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b")
# Session and tool ids: only the corpus's visibly fake UUIDs.
UUID = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
FAKE_UUID = re.compile(r"^([0-9a-f])\1{7}-|^11111111-2222-4333-8444-555555555555$|^22222222-|^99999999-")
# Home directories of generic users only.
HOME = re.compile(r"(?i)(?:/home/|[A-Z]:[\\/]+Users[\\/]+)([A-Za-z0-9._-]+)")
GENERIC_USERS = {"user", "admin", "deploy", "public", "default"}
ALLOWED_IP = re.compile(r"^(192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|127\.0\.0\.1$|0\.0\.0\.0$)")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--denylist")
    ap.add_argument("files", nargs="+")
    a = ap.parse_args()
    terms = []
    if a.denylist:
        terms = [t.strip().lower() for t in open(a.denylist, encoding="utf-8") if t.strip()]
    # One alternation, longest terms first, so thousands of terms stay fast.
    deny = re.compile(
        r"(?<![A-Za-z0-9])(" + "|".join(re.escape(t) for t in sorted(set(terms), key=len, reverse=True)) + r")(?![A-Za-z0-9])",
        re.I,
    ) if terms else None
    bad = 0
    for path in a.files:
        for n, line in enumerate(open(path, encoding="utf-8"), 1):
            for r in SECRETS:
                for m in r.finditer(line):
                    if not re.search(r"(?i)fake|example", line[max(0, m.start() - 20):m.end() + 20]):
                        print(f"{path}:{n}: secret-shaped string ({r.pattern[:30]})"); bad += 1
            for m in UUID.finditer(line):
                if not FAKE_UUID.match(m.group(0).lower()):
                    print(f"{path}:{n}: UUID that is not one of the fake ones"); bad += 1
            for m in HOME.finditer(line):
                if m.group(1).lower().strip(".") not in GENERIC_USERS:
                    print(f"{path}:{n}: home directory of a non-generic user"); bad += 1
            for m in IP.finditer(line):
                if all(0 <= int(x) < 256 for x in m.groups()) and not ALLOWED_IP.match(m.group(0)):
                    print(f"{path}:{n}: address outside the documentation ranges: {m.group(0)}"); bad += 1
            for m in deny.finditer(line) if deny else ():
                # The line number of the term in the denylist, never the term.
                print(f"{path}:{n}: denylisted term (#{terms.index(m.group(1).lower()) + 1})"); bad += 1
    if bad:
        print(f"{bad} problem(s)"); sys.exit(1)
    print(f"ok: {len(a.files)} file(s), {len(terms)} denylisted terms")


if __name__ == "__main__":
    main()
