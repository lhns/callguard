use super::*;

// --- Built-in rules ---------------------------------------------------------

/// A built-in rule that fired. `decision` is deny or ask.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub id: String,
    pub decision: Decision,
    pub reason: String,
}

/// The files that carry hook and policy configuration.
const PROTECTED_GLOBS: [&str; 15] = [
    "**/.claude/settings.json",
    "**/.claude/settings.local.json",
    "**/.callguard/**",
    "/etc/callguard/**",
    "**/.hermes/config.yaml",
    "**/.hermes/shell-hooks-allowlist.json",
    "**/.config/opencode/plugins/**",
    "**/.opencode/plugins/**",
    "**/.pi/agent/extensions/**",
    "**/.pi/extensions/**",
    // The Claude instruction bridge's state: an agent that could add a path
    // there would pick which .md files go to the judge provider.
    "**/callguard/instructions/**",
    // The ownership record: an agent that could add a path there would make
    // anything "its own".
    "**/callguard/sessions/**",
    // The user's backends file holds API keys and can send the judge anywhere.
    "**/callguard/backends.json",
    // The install directory: the user policy and the binary the hook runs.
    "**/callguard/policy*.json",
    "**/callguard/bin/**",
];

/// Files whose content is secret: a read of them asks, whatever else allows it.
const SECRET_READ_GLOBS: [&str; 1] = ["**/callguard/backends.json"];

/// The paths other than Claude settings, in a slash-normalized command line
/// (the alternatives after `.claude/`).
const PROTECTED_SHELL_REST: &str = concat!(
    r"|\.callguard\b|/etc/callguard|programdata/callguard",
    r"|\.hermes/(?:config\.yaml|shell-hooks-allowlist\.json|[^/\s]*[*?\[])|\.config/opencode/plugins|\.opencode/plugins|\.pi/(?:agent/)?extensions|callguard/instructions|callguard/sessions|callguard/backends\.json"
);

/// Finds those paths in a slash-normalized command line. A glob in the file
/// name (`.claude/*.json`) counts as naming them, and so does any
/// `.claude/settings*` name (a read of a backup asks too).
static PROTECTED_SHELL: LazyLock<Regex> = LazyLock::new(|| {
    builtin_regex(&format!(
        r"(?i)\.claude/(?:settings|[^/\s]*[*?\[]){PROTECTED_SHELL_REST}"
    ))
});

/// The same for a write: only the files Claude Code loads
/// (`settings.json`, `settings.local.json`), not `settings.json.bak`.
static PROTECTED_WRITE: LazyLock<Regex> = LazyLock::new(|| {
    builtin_regex(&format!(
        r"(?i)\.claude/(?:settings(?:\.local)?\.json(?:$|[^\w.\-])|settings\.[*?\[]|[^/\s]*[*?\[]){PROTECTED_SHELL_REST}"
    ))
});

/// The install directory's files, as a command names them: the user policy,
/// the backends file and the binary. Writes to them are denied, reads are not
/// (the backends file's read ask is `self-protect-read`).
static INSTALL_SHELL: LazyLock<Regex> = LazyLock::new(|| {
    builtin_regex(concat!(
        r"(?i)callguard/(?:bin(?:/|\b)|policy[\w.\-]*\.json(?:$|[^\w.\-])|backends\.json|callguard(?:\.prev)?\.exe)",
        // The binary where an install puts it on the path.
        r"|/(?:usr/(?:local/)?|opt/|\.local/|\.cargo/|home/[^/\s]+/\.local/)?bin/callguard(?:\.exe)?(?:$|[^\w.\-/])"
    ))
});

/// The names of whole-disk and partition block devices.
macro_rules! disk_dev_re {
    () => {
        "(?:sd|hd|vd|xvd|nvme|mmcblk|disk)"
    };
}

static DISK_WIPE: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    vec![
        builtin_regex(
            r"(?m)(?:^|[;&|(])\s*(?:(?:sudo|doas)\b[^;&|\n]*\s)?(?:\S*/)?mkfs(?:\.\w+)?\b",
        ),
        builtin_regex(concat!(r"\bdd\b[^;&|\n]*\bof=/dev/", disk_dev_re!())),
        builtin_regex(concat!(r">\s*/dev/", disk_dev_re!())),
        builtin_regex(r"(?i)(?:^|[;&|])\s*format(?:\.com)?\s+[a-z]:"),
        // A raw Windows disk, however the command writes it: \\.\PhysicalDrive0,
        // \\?\PhysicalDrive0, \\.\Harddisk0, \\.\HarddiskVolume1 (backslashes
        // doubled for a shell too, or slashes).
        builtin_regex(r"(?i)(?:\\+|/+)[.?](?:\\+|/+)(?:physicaldrive|harddisk(?:volume)?)\d"),
        // A raw volume, \\.\C: or \\?\C:, only when the colon ends the path:
        // \\?\C:\Users\x is an ordinary long path.
        builtin_regex(r#"(?i)(?:\\+|/+)[.?](?:\\+|/+)[a-z]:(?:$|[\s'"`;&|)<>])"#),
    ]
});

static FORK_BOMB: LazyLock<Regex> =
    LazyLock::new(|| builtin_regex(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:"));

/// Cuts a command line at separators, subshells and command substitutions, so
/// each piece starts at a command position.
pub(crate) static SEGMENT_SPLIT: LazyLock<Regex> =
    LazyLock::new(|| builtin_regex("[;&|\\n\\r()`]+"));
static RM_DANGER: LazyLock<Regex> = LazyLock::new(|| {
    builtin_regex(
        r"(?i)^(?:/+\*?|~/?\*?|(?:\$home|\$\{home\}|\$env:(?:userprofile|home)|%userprofile%)/?\*?|(?:\./)?\.git/?|[a-z]:/?\*?)$",
    )
});
static UNIX_FLAGS: LazyLock<Regex> = LazyLock::new(|| builtin_regex(r"^-[a-zA-Z]+$")); // -rf, -Rfv
static WIN_FLAG: LazyLock<Regex> = LazyLock::new(|| builtin_regex(r"^/[a-zA-Z]$"));

/// Commands that delete files.
const REMOVERS: [&str; 7] = ["rm", "rmdir", "rd", "del", "erase", "remove-item", "ri"];

/// The wrappers run the rest of their arguments as a command (shells with -c
/// too). Returns the options that take a separate argument, and "#n" says that
/// n positional arguments precede the command; None if `name` is no wrapper.
pub(super) fn wrapper(name: &str) -> Option<&'static [&'static str]> {
    Some(match name {
        "sudo" => &[
            "-u",
            "-g",
            "-C",
            "-D",
            "-h",
            "-p",
            "-r",
            "-t",
            "-T",
            "-U",
            "--user",
            "--group",
            "--chdir",
            "--chroot",
            "--close-from",
            "--host",
            "--prompt",
            "--role",
            "--type",
            "--command-timeout",
            "--other-user",
        ],
        "doas" => &["-u", "-C"],
        // `-S` takes the command as its value: it is not skipped.
        "env" => &["-u", "-C", "--unset", "--chdir"],
        "nice" => &["-n", "--adjustment"],
        "ionice" => &["-c", "-n", "-p"],
        "timeout" => &["-s", "-k", "--signal", "--kill-after", "#1"],
        "stdbuf" => &["-i", "-o", "-e"],
        "chroot" => &["#1"],
        "xargs" => &["-a", "-d", "-E", "-I", "-L", "-n", "-P", "-s"],
        "exec" => &["-a"],
        "time" => &["-f", "-o"],
        "flock" => &[
            "-w",
            "-E",
            "--timeout",
            "--wait",
            "--conflict-exit-code",
            "#1",
        ],
        "wsl" => &["-d", "--distribution", "-u", "--user", "--cd"],
        "command" | "nohup" | "setsid" | "busybox" | "sh" | "bash" | "zsh" | "dash" | "fish"
        | "csh" | "tcsh" | "eval" | "{" | "!" | "if" | "then" | "elif" | "else" | "do"
        | "while" | "until" => &[],
        _ => return None,
    })
}

/// Programs that run the text after a command flag: `su -c`, `cmd /c`,
/// `powershell -Command` (any prefix of it, `-c` too). Returns whether a
/// lower-case token is that flag.
fn command_flag(name: &str) -> Option<fn(&str) -> bool> {
    Some(match name {
        "su" => |t| t == "-c" || t == "--command",
        "cmd" => |t| matches!(t, "/c" | "/k" | "/r"),
        "powershell" | "pwsh" => |t| t.len() > 1 && "-command".starts_with(t),
        _ => return None,
    })
}

/// The index of the command a wrapper at `toks[i - 1]` runs.
pub(super) fn skip_wrapper(toks: &[&str], mut i: usize, valued: &[&str]) -> usize {
    let mut positional = valued
        .iter()
        .find_map(|o| o.strip_prefix('#'))
        .and_then(|n| n.parse::<usize>().ok())
        .unwrap_or(0);
    while i < toks.len() {
        let t = toks[i];
        if t == "--" {
            return i + 1;
        } else if t.starts_with('-') && t.len() > 1 {
            i += 1;
            if valued.contains(&t) {
                i += 1; // the option's value
            }
        } else if t.contains('=') {
            i += 1; // env VAR=value
        } else if positional > 0 {
            positional -= 1;
            i += 1;
        } else {
            return i;
        }
    }
    i
}

/// A deletion command found at a command position.
pub(crate) struct Removal<'a> {
    pub recursive: bool,
    pub no_preserve_root: bool,
    /// The words that are neither options nor Windows switches.
    pub targets: Vec<&'a str>,
}

/// The index of the command `toks` runs, after wrappers such as sudo, timeout
/// or `sh -c` and `VAR=value` prefixes.
pub(crate) fn command_start(toks: &[&str]) -> usize {
    let mut i = 0;
    while i < toks.len() {
        let name = prog_name(toks[i], true);
        if let Some(is_flag) = command_flag(&name) {
            // The command is the text after the flag; without one, nothing
            // runs that we can read.
            let at = toks[i + 1..]
                .iter()
                .position(|t| is_flag(&t.to_lowercase()));
            i = at.map_or(toks.len(), |k| i + k + 2);
            continue;
        }
        if let Some(valued) = wrapper(&name) {
            i = skip_wrapper(toks, i + 1, valued);
            continue;
        }
        if toks[i].contains('=') {
            i += 1; // VAR=value prefix
            continue;
        }
        break;
    }
    i
}

/// The deletion command `toks` runs (`rm`, `rmdir`, `Remove-Item`, ...) after
/// wrappers such as sudo, timeout or `sh -c` and `VAR=value` prefixes, if it is
/// one.
pub(crate) fn removal<'a>(toks: &[&'a str]) -> Option<Removal<'a>> {
    let i = command_start(toks);
    let name = prog_name(toks.get(i)?, true);
    if !REMOVERS.contains(&name.as_str()) {
        return None;
    }
    let mut out = Removal {
        recursive: false,
        no_preserve_root: false,
        targets: Vec::new(),
    };
    for t in &toks[i + 1..] {
        let lower = t.to_lowercase();
        // GNU rm takes any unambiguous prefix of a long option.
        if t.len() > 3 && "--no-preserve-root".starts_with(t) {
            out.no_preserve_root = true;
        }
        if (t.len() > 2 && "--recursive".starts_with(t))
            || (t.len() > 1 && "-recurse".starts_with(&lower)) // PowerShell accepts -r, -rec, ...
            || ((name == "rm" || name == "rmdir")
                && UNIX_FLAGS.is_match(t)
                && t.contains(['r', 'R']))
        {
            out.recursive = true;
        } else if t.starts_with('-') {
            // any other option
        } else if WIN_FLAG.is_match(t) && name != "rm" {
            out.recursive = out.recursive || lower == "/s";
        } else {
            out.targets.push(t);
        }
    }
    Some(out)
}

/// Whether a shell command recursively deletes a root-like target (`/`, `~`,
/// `$HOME`, a drive root, `.git`) or passes `--no-preserve-root`, at a command
/// position: after wrappers such as sudo, timeout or `sh -c`, so text inside
/// an ordinary argument does not fire it.
pub(crate) fn rm_root(command: &str) -> bool {
    for seg in SEGMENT_SPLIT.split(command) {
        let unquoted = seg.replace(['"', '\''], "");
        let toks: Vec<&str> = unquoted
            .split_whitespace()
            .flat_map(|t| match t.strip_prefix("--split-string=") {
                Some(cmd) => vec!["--split-string", cmd],
                None => vec![t],
            })
            .collect();
        let Some(r) = removal(&toks) else { continue };
        if r.no_preserve_root
            || (r.recursive
                && r.targets
                    .iter()
                    .any(|t| RM_DANGER.is_match(&path_clean(&t.replace('\\', "/")))))
        {
            return true;
        }
    }
    false
}

/// Whether a command line recursively deletes something (`rm -r`,
/// `Remove-Item -Recurse`, `rd /s`, `del /s`) or runs `git clean -fd`/`-fx`.
fn deletes_recursively(command: &str) -> bool {
    SEGMENT_SPLIT.split(command).any(|seg| {
        let unquoted = seg.replace(['"', '\''], "");
        let toks: Vec<&str> = unquoted.split_whitespace().collect();
        if removal(&toks).is_some_and(|r| r.recursive) {
            return true;
        }
        let Some(g) = toks.iter().position(|t| prog_name(t, true) == "git") else {
            return false;
        };
        let rest = &toks[g + 1..];
        let flags = |c: char| {
            rest.iter()
                .any(|t| t.starts_with('-') && !t.starts_with("--") && t[1..].contains(c))
        };
        rest.contains(&"clean")
            && (rest.contains(&"--force") || flags('f'))
            && (flags('d') || flags('x'))
    })
}

/// Whether `command` runs `callguard trust` (anything but `--list`). Read from
/// the raw text, as the other built-ins are: quotes and a path or `.exe` on the
/// program do not hide it. It misses a script written earlier, a program name
/// the shell expands, a renamed copy of the binary and a wrapper that builds
/// the command at run time; the terminal requirement of the verb is the second
/// lock.
pub(crate) fn runs_trust_verb(command: &str) -> bool {
    // The text as written, and with quotes and backslashes removed, where
    // `tr""ust` is `trust`.
    [command.to_owned(), unquoted(command)].iter().any(|text| {
        SEGMENT_SPLIT.split(text).any(|seg| {
            let words: Vec<String> = seg
                .replace(['\'', '"'], " ")
                .split_whitespace()
                .map(str::to_owned)
                .collect();
            words.iter().enumerate().any(|(i, w)| {
                prog_name(w, true) == "callguard"
                    && words.get(i + 1).is_some_and(|n| n == "trust")
                    && !plain_list(&words[i + 2..])
            })
        })
    })
}

/// Whether the arguments of `callguard trust` ask for the listing, and
/// nothing else: `--list` is there and every spelling of it is a bare flag.
/// The last value of a flag wins, so `--list --list=false` is not a list.
fn plain_list(args: &[String]) -> bool {
    let lists: Vec<&String> = args
        .iter()
        .filter(|a| {
            a.starts_with('-') && a.trim_start_matches('-').split('=').next() == Some("list")
        })
        .collect();
    !lists.is_empty() && lists.iter().all(|a| *a == "--list" || *a == "-list")
}

/// `s` without quotes and backslashes: how a shell reads a word split by empty
/// quotes (`.cla""ude`) or escapes (`.cl\aude`). Shell guards read both this
/// and the raw text. Globs and variables stay a known limit.
fn unquoted(s: &str) -> String {
    s.replace(['"', '\'', '\\'], "")
}

/// Tool writes to the trust record are denied; shell commands that name it or
/// run the trust verb ask. Always on.
fn trust_guard(c: &Call) -> Option<Hit> {
    let file = crate::trust::FILE;
    let named = |s: &str| {
        s.to_ascii_lowercase().contains(file) || unquoted(s).to_ascii_lowercase().contains(file)
    };
    let hit = |decision: Decision, reason: &str| {
        Some(Hit {
            id: "self-protect-trust".into(),
            decision,
            reason: reason.into(),
        })
    };
    if c.kind == KIND_WRITE {
        if c.paths()
            .any(|p| p.to_ascii_lowercase().ends_with(&format!("/{file}")))
        {
            return hit(
                Decision::Deny,
                "callguard denies edits to its project trust record; the user runs `callguard trust`",
            );
        }
        if c.path.is_none() && named(&c.whole) {
            return hit(
                Decision::Ask,
                "edit names the project trust record; a human should confirm",
            );
        }
    }
    if c.kind == KIND_SHELL && !c.command.is_empty() {
        if c.commands().any(named) {
            return hit(
                Decision::Ask,
                "command names the project trust record; a human should confirm",
            );
        }
        if c.commands().any(runs_trust_verb) {
            return hit(
                Decision::Ask,
                "command runs `callguard trust`, which grants project rules; a human should confirm",
            );
        }
    }
    None
}

/// The always-on layer 0.
#[derive(Debug)]
pub(crate) struct Builtin {
    env: Env,
    disabled: Vec<String>,
    /// Write targets.
    protected: Vec<LazyRegex>,
    /// Read targets that ask.
    secret: Vec<LazyRegex>,
    /// Extra files as they may appear in a command, folded.
    extra: Vec<String>,
}

impl Builtin {
    /// Compiles the built-in rules, minus the `disabled` ids. `extra` are
    /// further files for the self-protection rules (such as an explicit policy
    /// file).
    pub fn new(env: Env, disabled: &[String], extra: &[String]) -> Result<Builtin, RulesError> {
        let mut globs: Vec<String> = PROTECTED_GLOBS.iter().map(|g| (*g).to_owned()).collect();
        let sys_dir = std::path::Path::new(&policy::system_path())
            .parent()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        globs.push(format!("{}/**", env.slash(&sys_dir)));
        let mut protected = Vec::new();
        for g in &globs {
            protected.push(env.compile_glob(g)?);
        }
        let secret = SECRET_READ_GLOBS
            .iter()
            .map(|g| env.compile_glob(g))
            .collect::<Result<Vec<_>, _>>()?;
        let mut folded_extra = Vec::new();
        for p in extra {
            // Cleaned like the paths of a call, so a `..` in the setting still matches.
            let p = env.normalize(p, "");
            let mut pat = format!("^{}$", ::regex::escape(&p));
            if env.caseless() {
                pat.insert_str(0, "(?i)");
            }
            protected.push(LazyRegex::new(&pat)?);
            folded_extra.push(env.fold(&p));
            let slashed_home = env.slash(&env.home);
            let home = slashed_home.strip_suffix('/').unwrap_or(&slashed_home);
            if !home.is_empty()
                && env.in_dir(&p, home)
                && let Some(rest) = p.get(home.len()..)
            {
                folded_extra.push(env.fold(&format!("~{rest}")));
                folded_extra.push(env.fold(&format!("$HOME{rest}")));
            }
        }
        Ok(Builtin {
            env,
            disabled: disabled.to_vec(),
            protected,
            secret,
            extra: folded_extra,
        })
    }

    /// Whether `text` (a command line or a tool input) names a hook or policy
    /// file.
    fn names_protected(&self, text: &str) -> bool {
        [text.to_owned(), unquoted(text)].iter().any(|text| {
            let text = self.env.slash(text);
            if PROTECTED_SHELL.is_match(&text) {
                return true;
            }
            let folded = self.env.fold(&text);
            self.extra.iter().any(|p| folded.contains(p.as_str()))
        })
    }

    /// Whether `text` names a file whose change disables callguard: the hook
    /// and policy files, or the install directory.
    fn names_write_target(&self, text: &str) -> bool {
        [text.to_owned(), unquoted(text)].iter().any(|text| {
            let text = self.env.slash(text);
            if PROTECTED_WRITE.is_match(&text) || INSTALL_SHELL.is_match(&text) {
                return true;
            }
            let folded = self.env.fold(&text);
            self.extra.iter().any(|p| folded.contains(p.as_str()))
        })
    }

    /// The first built-in rule that fires for `c`. Hard denies are checked
    /// before the self-protection ask.
    pub fn check(&self, c: &Call) -> Option<Hit> {
        // The trust record guard has no id: `disable_builtin` cannot name it.
        if let Some(hit) = trust_guard(c) {
            return Some(hit);
        }
        // Like the trust record guard, it has no id for `disable_builtin`.
        if c.kind == KIND_READ
            && c.paths()
                .any(|p| self.secret.iter().any(|re| re.is_match(p)))
        {
            return Some(Hit {
                id: "self-protect-read".into(),
                decision: Decision::Ask,
                reason: format!(
                    "read of callguard's backends file, which holds API keys ({}); a human should confirm",
                    c.path.as_deref().unwrap_or_default()
                ),
            });
        }
        let on = |id: &str| !self.disabled.iter().any(|d| d == id);
        let hit = |id: &str, decision: Decision, reason: String| {
            Some(Hit {
                id: id.into(),
                decision,
                reason,
            })
        };
        if c.kind == KIND_WRITE && on("self-protect-write") {
            if c.paths()
                .any(|p| self.protected.iter().any(|re| re.is_match(p)))
            {
                return hit(
                    "self-protect-write",
                    Decision::Deny,
                    format!(
                        "callguard denies edits to hook and policy files ({}); ask the user to change them",
                        c.path.as_deref().unwrap_or_default()
                    ),
                );
            }
            // Patch tools carry their target paths inside the input.
            if c.path.is_none() && self.names_protected(&c.whole) {
                return hit(
                    "self-protect-write",
                    Decision::Ask,
                    "edit names a hook or policy file; a human should confirm".into(),
                );
            }
        }
        // The destructive checks read the text that executes; self-protection
        // reads everything, a heredoc body included.
        if c.kind == KIND_SHELL && !c.command.is_empty() {
            if on("rm-root") && c.exec_commands().any(rm_root) {
                return hit(
                    "rm-root",
                    Decision::Deny,
                    "recursive deletion of a root, home or .git directory".into(),
                );
            }
            if on("disk-wipe")
                && c.exec_commands()
                    .any(|cmd| DISK_WIPE.iter().any(|re| re.is_match(cmd)))
            {
                return hit(
                    "disk-wipe",
                    Decision::Deny,
                    "command formats or overwrites a disk".into(),
                );
            }
            if on("fork-bomb") && c.exec_commands().any(|cmd| FORK_BOMB.is_match(cmd)) {
                return hit("fork-bomb", Decision::Deny, "fork bomb".into());
            }
            // Another session's scratch directory is that session's work.
            if on("foreign-session-scratch")
                && c.exec_commands().any(|cmd| {
                    crate::ownership::names_foreign_scratch(cmd, &c.session_id)
                        && deletes_recursively(cmd)
                })
            {
                return hit(
                    "foreign-session-scratch",
                    Decision::Ask,
                    "recursive delete in another session's Claude scratch directory; a human should confirm".into(),
                );
            }
            if on("self-protect-write-shell")
                && c.exec_commands()
                    .any(|cmd| shellwrite::writes_protected(cmd, &|t| self.names_write_target(t)))
            {
                return hit(
                    "self-protect-write-shell",
                    Decision::Deny,
                    "command writes a hook, policy or install file of callguard; the user changes those by hand".into(),
                );
            }
            if on("self-protect-shell") && c.commands().any(|cmd| self.names_protected(cmd)) {
                return hit(
                    "self-protect-shell",
                    Decision::Ask,
                    "command names a hook or policy file; a human should confirm".into(),
                );
            }
        }
        None
    }
}
