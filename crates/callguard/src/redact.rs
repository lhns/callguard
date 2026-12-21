//! Masks secrets in text that is about to be shown or stored (the replay
//! sheet, later the decision log). Best effort: it knows common token shapes
//! and `name=value` pairs, not every secret. A shell variable reference
//! (`$TOKEN`) is not a secret and stays.

use std::borrow::Cow;
use std::sync::LazyLock;

use regex::{Captures, Regex};

const MASK: &str = "[REDACTED]";

fn re(p: &str) -> Regex {
    Regex::new(p).expect("redaction pattern is valid")
}

/// Whole matches that are secrets.
static WHOLE: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    [
        r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\z)",
        r"sk-ant-[A-Za-z0-9_-]{4,}",
        r"\bsk-[A-Za-z0-9_-]{20,}",
        r"\bgh[pousr]_[A-Za-z0-9]{16,}",
        r"\bgithub_pat_[A-Za-z0-9_]{16,}",
        r"\bAKIA[0-9A-Z]{16}\b",
    ]
    .map(re)
    .into()
});

/// `prefix` then the secret: only the secret is replaced. The secret is group 2.
static PREFIXED: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    [
        r#"(?i)(\bauthorization:\s*(?:token|bearer|basic)\s+)([^\s'"]+)"#,
        r#"(?i)(\bx-api-key:\s*)([^\s'"]+)"#,
        r#"(?i)((?:api[_-]?key|token|secret|password|passwd)['"]?\s*[:=]\s*['"]?)([^\s'"]{8,})"#,
        // URL userinfo: https://user:SECRET@host
        r#"(?i)(\b[a-z][a-z0-9+.-]*://[^/\s:@'"]+:)([^@\s/'"]+)(@)"#,
        // A secret passed as a flag: `--password gb0-pass-1234`, `--token=x`.
        r#"(?i)((?:^|\s)--?(?:password|passwd|pass|token|secret|api-?key)(?:=|\s+)['"]?)([^\s'"]{4,})()"#,
        // curl only: `socat -u UNIX-CONNECT:/x` is not a login.
        r#"(\bcurl\b[^\n|;&]*?\s(?:-u|--user)[\s=]+['"]?[^\s:'"]+:)([^\s'"]+)"#,
    ]
    .map(re)
    .into()
});

static ASSIGN: LazyLock<Regex> =
    LazyLock::new(|| re(r#"\b([A-Za-z_][A-Za-z0-9_]*)=(['"]?)([A-Za-z0-9_-]+)"#));

static SECRET_NAME: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?i)TOKEN|KEY|SECRET|PASS|PW|CRED|AUTH"));

fn is_hex40(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// `text` with secrets replaced by `[REDACTED]`.
pub fn redact(text: &str) -> String {
    let mut s = Cow::Borrowed(text);
    for r in WHOLE.iter() {
        if let Cow::Owned(o) = r.replace_all(&s, MASK) {
            s = Cow::Owned(o);
        }
    }
    for r in PREFIXED.iter() {
        let o = r.replace_all(&s, |c: &Captures| {
            let secret = &c[2];
            if secret.starts_with('$') {
                return c[0].to_owned();
            }
            format!("{}{MASK}{}", &c[1], c.get(3).map_or("", |m| m.as_str()))
        });
        if let Cow::Owned(o) = o {
            s = Cow::Owned(o);
        }
    }
    // A 40-hex value is a token whatever its name (a git sha has no `NAME=`).
    let o = ASSIGN.replace_all(&s, |c: &Captures| {
        let value = &c[3];
        // A named secret is masked from 8 characters: a short test password
        // (`TPW='Pw-x1234'`) leaked through the earlier 24-character floor.
        if is_hex40(value) || (value.len() >= 8 && SECRET_NAME.is_match(&c[1])) {
            format!("{}={}{MASK}", &c[1], &c[2])
        } else {
            c[0].to_owned()
        }
    });
    o.into_owned()
}

#[cfg(test)]
mod tests;
