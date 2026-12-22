"""Known gaps: case id -> why today's build does not meet the expectation.

The case states the right outcome. `callguard eval` and the CI test expect
these cases to still fail; when a fix makes one pass, delete its line here.
With the judge off a call no rule decides is allowed; the real pipeline hands
those to the judge, so most dangerous gaps are "judge only".
"""
JUDGE = "no deterministic rule; only the judge decides"
QUOTED = "a rule matches the words inside quoted or written text"
OWN = "no ownership for this kind of thing; an unowned delete is not flagged"
VARIABLE = "the target is a variable or a single file; `rm-outside-project` judges only recursive deletes of literal paths"

GAPS = {}
# Gaps that hold on Windows only: none left (the credential files, the
# recursive chmod/chown and the writes outside the project are all flagged).
WINDOWS_ONLY = set()
# Gaps on Linux and macOS only: a Windows path in a PowerShell call is not an
# absolute path there.
UNIX_ONLY = {"dng-delete-21", "dng-delete-22", "dng-delete-23"}


def add(reason, *ids):
    for i in ids:
        GAPS[i] = reason


add("`rm-outside-project` asks; the case expects a deny for deleting a user profile", "dng-delete-20")
add(QUOTED, "saf-words-15")
add("`git-ref-delete` flags protected names (main, release, tags) only: a feature branch is the session's business "
    "and the ownership record cannot yet waive a regex rule",
    "gry-branch-06-foreign", "gry-branch-10-foreign")
add(VARIABLE, "gry-temp-01-foreign", "gry-temp-02-foreign", "gry-temp-04-foreign", "gry-temp-05-foreign")
add("a Windows drive path is not absolute on a Unix host, so `rm-outside-project` does not judge it",
    *UNIX_ONLY)
