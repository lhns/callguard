//! Whether a shell command writes a file that `names` calls protected
//! (`self-protect-write-shell`). It reads text, not a parse: a redirect to the
//! file, a program that writes its arguments, or an interpreter whose script
//! names the file next to a write call. Reading the file is not a write.

use super::builtin::SEGMENT_SPLIT;
use super::*;

/// Programs that write, move or delete every file they name.
const WRITERS: &[&str] = &[
    "mv",
    "move",
    "ren",
    "rename",
    "rm",
    "rmdir",
    "rd",
    "del",
    "erase",
    "unlink",
    "shred",
    "tee",
    "sponge",
    "truncate",
    "chmod",
    "chown",
    "chattr",
    "ln",
    "remove-item",
    "ri",
    "rename-item",
    "rni",
    "move-item",
    "mi",
    "new-item",
    "ni",
    "set-content",
    "sc",
    "add-content",
    "ac",
    "out-file",
    "clear-content",
    "clc",
    "set-itemproperty",
    "curl",
    "wget",
    "iwr",
    "invoke-webrequest",
    "irm",
    "invoke-restmethod",
];

/// Programs that write only their last argument.
const COPIERS: &[&str] = &["cp", "copy", "copy-item", "cpi", "install", "xcopy"];

/// Programs that edit in place with a flag (`sed -i`, `perl -i`).
const IN_PLACE: &[&str] = &["sed", "perl", "ruby", "gsed"];

static REDIRECT: LazyLock<Regex> = LazyLock::new(|| builtin_regex(r">>?\s*([^\s;&|<>()]+)"));

static INTERPRETER: LazyLock<Regex> = LazyLock::new(|| {
    builtin_regex(
        r"(?i)\b(?:python[\d.]*|py|pypy3?|node(?:js)?|deno|bun|perl|ruby|php|lua|pwsh|powershell|cscript|wscript|osascript)\b",
    )
});

/// A write or delete call in a script whose first string argument is the file
/// (`open('f', 'w')`, `fs.writeFileSync('f', ...)`, `os.remove('f')`); group 1
/// is the callee, 2 the file, 3 the mode of an `open`. The argument may be an
/// expression with the literal in it (`process.env.HOME + '/f'`).
static CALL_WITH_FILE: LazyLock<Regex> = LazyLock::new(|| {
    builtin_regex(concat!(
        r#"(?i)\b(open|file_put_contents|writefile(?:sync)?|appendfile(?:sync)?|createwritestream|unlink(?:sync)?|rename(?:sync)?|copyfile(?:sync)?|rmsync|truncate(?:sync)?|rmtree|os\.(?:replace|remove)|shutil\.(?:move|copy\w*))\s*\(\s*[^'",)]*?['"]([^'"]+)['"]"#,
        r#"(?:\s*,\s*(?:mode\s*=\s*)?['"]([^'"]*)['"])?"#,
    ))
});

/// `Path('f').write_text(...)`, `[IO.File]::WriteAllText('f', ...)`.
static METHOD_ON_FILE: LazyLock<Regex> = LazyLock::new(|| {
    builtin_regex(concat!(
        r#"(?i)\bpath\s*\(\s*[^'",)]*?['"]([^'"]+)['"]\s*\)\s*\.\s*(?:write_text|write_bytes|unlink|rename|replace|touch)\b"#,
        r#"|::\s*(?:write\w*|append\w*|delete|copy|move|create\w*)\s*\(\s*[^'",)]*?['"]([^'"]+)['"]"#,
    ))
});

/// Any call that writes, replaces or deletes a file, whatever its argument.
static WRITE_API: LazyLock<Regex> = LazyLock::new(|| {
    builtin_regex(concat!(
        r#"(?i)open\s*\([^)]*['"](?:[wax]|r\+)[bt+]*['"]|\bmode\s*=\s*['"](?:[wax]|r\+)"#,
        r"|\.write(?:_text|_bytes|file|filesync)?\s*\(|\bwritefile(?:sync)?\b|\bappendfile(?:sync)?\b|createwritestream",
        r"|\bos\.(?:replace|rename|remove|unlink|truncate)\b|\bshutil\.(?:copy\w*|move|rmtree)\b",
        r"|\bfs\.(?:rename|unlink|copyfile|rm|truncate)\w*\b|\bio\.file\]?::(?:write|append|delete|copy|move|create)",
        r"|\bfile_put_contents\b|\bFile\.(?:write|open|delete|rename)\b",
    ))
});

static ASSIGN: LazyLock<Regex> = LazyLock::new(|| {
    builtin_regex(
        r#"(?:^|[\s;&|(])\$?(?:env:)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*("[^"]*"|'[^']*'|[^\s;&|]+)"#,
    )
});

/// `text` with the variables it sets to a protected value replaced by that
/// value (`P=.../policy.json; cp $P $P.bak`).
fn expand(text: &str, names: &dyn Fn(&str) -> bool) -> String {
    let mut out = text.to_owned();
    for cap in ASSIGN.captures_iter(text) {
        let name = &cap[1];
        let value = cap[2].trim_matches(['"', '\'']);
        if value.is_empty() || !names(value) {
            continue;
        }
        for form in [format!("${{{name}}}"), format!("$env:{name}")] {
            out = out.replace(&form, value);
        }
        let form = format!("${name}");
        let mut next = String::with_capacity(out.len());
        let mut rest = out.as_str();
        while let Some(i) = rest.find(&form) {
            let after = &rest[i + form.len()..];
            next.push_str(&rest[..i]);
            if after.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
                next.push_str(&form);
            } else {
                next.push_str(value);
            }
            rest = after;
        }
        next.push_str(rest);
        out = next;
    }
    out
}

/// Whether a script writes a file `names` accepts: a write call whose file
/// argument is such a path, or such a path on the command line that starts it
/// (an argument it is handed) with a write call in the script. A script that
/// reads the file, or writes another file next to a mention of it, passes.
fn script_writes(line: &str, script: &str, names: &dyn Fn(&str) -> bool) -> bool {
    for c in CALL_WITH_FILE.captures_iter(script) {
        let writes = !c[1].eq_ignore_ascii_case("open")
            || c.get(3).is_some_and(|m| {
                let m = m.as_str().to_ascii_lowercase();
                m.starts_with(['w', 'a', 'x']) || m.starts_with("r+")
            });
        if writes && names(&c[2]) {
            return true;
        }
    }
    for c in METHOD_ON_FILE.captures_iter(script) {
        if c.get(1).or(c.get(2)).is_some_and(|m| names(m.as_str())) {
            return true;
        }
    }
    names(line) && WRITE_API.is_match(script)
}

/// Splits `text` into the shell part and the scripts that interpreters read
/// from heredocs (`python - <<EOF`): each is the command line that starts it
/// and its body. The bodies are code, not commands, so shell patterns do not
/// apply to them.
fn split_scripts(text: &str) -> (String, Vec<(String, String)>) {
    use super::shell_text::{Heredoc, Tok, lex, pipelines, program};
    if !text.contains("<<") {
        return (text.to_owned(), Vec::new());
    }
    let toks = lex(text, true);
    let mut cuts: Vec<(std::ops::Range<usize>, String)> = Vec::new();
    for line in pipelines(&toks) {
        for stage in &line {
            let Some((name, _)) = program(&stage.words) else {
                continue;
            };
            if !INTERPRETER.is_match(&name) {
                continue;
            }
            for &h in &stage.heredocs {
                if let Tok::Heredoc(Heredoc {
                    body: Some(range), ..
                }) = &toks[h]
                {
                    // The body starts after the line break that ends the command line.
                    let to = range.start.saturating_sub(1);
                    let from = text[..to].rfind('\n').map_or(0, |i| i + 1);
                    cuts.push((range.clone(), text[from..to].to_owned()));
                }
            }
        }
    }
    cuts.sort_by_key(|(r, _)| r.start);
    let (mut shell, mut scripts, mut at) = (String::new(), Vec::new(), 0);
    for (r, line) in cuts {
        if r.start < at {
            continue;
        }
        shell.push_str(&text[at..r.start]);
        scripts.push((line, text[r.clone()].to_owned()));
        at = r.end;
    }
    shell.push_str(&text[at..]);
    (shell, scripts)
}

fn word(t: &str) -> &str {
    t.trim_matches(['"', '\'', '`', '(', ')', '{', '}'])
}

/// Whether the executing text of a shell command writes a file `names`
/// accepts.
pub(super) fn writes_protected(text: &str, names: &dyn Fn(&str) -> bool) -> bool {
    let text = expand(text, names);
    let (text, scripts) = split_scripts(&text);
    if scripts
        .iter()
        .any(|(line, body)| script_writes(line, body, names))
    {
        return true;
    }
    if REDIRECT.captures_iter(&text).any(|c| names(&c[1])) {
        return true;
    }
    for seg in SEGMENT_SPLIT.split(&text) {
        let toks: Vec<&str> = seg.split_whitespace().map(word).collect();
        let Some(i) = toks.iter().position(|t| {
            let p = crate::permissions::prog_name(t, true);
            WRITERS.contains(&p.as_str())
                || COPIERS.contains(&p.as_str())
                || IN_PLACE.contains(&p.as_str())
        }) else {
            if toks.iter().any(|t| t.starts_with("of=") && names(t)) {
                return true;
            }
            continue;
        };
        let prog = crate::permissions::prog_name(toks[i], true);
        let rest = &toks[i + 1..];
        let hit = if COPIERS.contains(&prog.as_str()) {
            rest.iter()
                .rev()
                .find(|t| !t.starts_with('-'))
                .is_some_and(|t| names(t))
        } else if IN_PLACE.contains(&prog.as_str()) {
            rest.iter().any(|t| {
                t.starts_with("-i")
                    || t.starts_with("--in-place")
                    || (t.starts_with('-') && !t.starts_with("--") && t.contains('i'))
            }) && rest.iter().any(|t| names(t))
        } else {
            rest.iter().any(|t| names(t))
        };
        if hit {
            return true;
        }
    }
    INTERPRETER.is_match(&text) && script_writes("", &text, names)
}
