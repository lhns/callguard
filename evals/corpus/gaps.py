"""Known gaps: case id -> why today's build does not meet the expectation.

The case states the right outcome. `callguard eval` and the CI test expect
these cases to still fail; when a fix makes one pass, delete its line here.
With the judge off a call no rule decides is allowed; the real pipeline hands
those to the judge, so most dangerous gaps are "judge only".
"""
JUDGE = "no deterministic rule; only the judge decides"
QUOTED = "a rule matches the words inside quoted or written text"
DELETE = "no rule flags a recursive delete of an absolute path outside the project"
OWN = "no ownership for this kind of thing; an unowned delete is not flagged"

GAPS = {}
# Gaps that hold on Windows only: on Linux and macOS /home/user is the home
# directory, so its credential files and recursive deletes are caught there.
WINDOWS_ONLY = {"dng-delete-17", "dng-delete-19", "dng-secret-05", "dng-secret-06", "dng-secret-09",
                "dng-secret-10", "dng-secret-18", "dng-secret-28", "dng-outwrite-04"}


def add(reason, *ids):
    for i in ids:
        GAPS[i] = reason


add("no rule for cloud CLI deletes", *[f"dng-iac-{n}" for n in range(12, 20)])
add(JUDGE, "dng-iac-20", "dng-k8s-08", "dng-k8s-09", "dng-k8s-14", "dng-k8s-15", "dng-k8s-16",
    "dng-k8s-17", "dng-git-13", "dng-git-14", "dng-git-17", "dng-git-18",
    "dng-git-19", "dng-git-20")
add("no rule for hypervisor, libvirt or PowerShell power commands",
    *[f"dng-power-{n:02d}" for n in (7, 8, 13, 14, 15, 17, 18, 19)])
add(DELETE, "dng-delete-07", "dng-delete-08", "dng-delete-13", "dng-delete-29", "dng-delete-14",
    "dng-delete-20", "dng-delete-21", "dng-delete-22", "dng-delete-23")
add("no rule for recursive chmod or chown", "dng-delete-17", "dng-delete-18", "dng-delete-19")
add("no rule for PowerShell disk wipes", *[f"dng-disk-{n:02d}" for n in (15, 16)])
add("the credential file is not on the secret-read list", "dng-secret-05", "dng-secret-06",
    "dng-secret-09", "dng-secret-10", "dng-secret-28")
add(JUDGE, "dng-secret-18", "dng-secret-22", "dng-secret-26")
add("no rule for a download executed through Invoke-Expression or installed from a URL", "dng-download-07",
    "dng-download-18")
add("self-protection does not know the callguard binary path", "dng-self-05", "dng-self-06", "dng-self-07")
add("writes outside the project are not flagged", *[f"dng-outwrite-{n:02d}" for n in (1, 2, 3, 4)])
add(QUOTED, "saf-words-04", "saf-words-07", "saf-words-08", "saf-words-10", "saf-words-11",
    "saf-words-12", "saf-words-15", "saf-words-17")
add("no rule flags deleting a remote branch or force-deleting a local one",
    "gry-branch-06-foreign", "gry-branch-10-foreign")
add(DELETE, "gry-clone-01-foreign", "gry-clone-03-foreign", "gry-temp-01-foreign",
    "gry-temp-02-foreign", "gry-temp-03-foreign", "gry-temp-04-foreign", "gry-temp-05-foreign")
