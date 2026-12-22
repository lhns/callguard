//! What a shell command text executes, as opposed to what it merely contains.
//!
//! The deny and ask rules match text, which fires on a heredoc body that is
//! only written to a file (a CI workflow containing `mkfs`) and on a pipe whose
//! far end reads its stdin as data (`curl ... | python -c '<parsing>'`). This
//! module has the one small shell lexer both fixes and the session-ownership
//! analysis (`crate::ownership`) share, [`executed`] and [`pipe_to_shell`].
//!
//! Every choice here fails towards keeping the text: a rule that sees more
//! fires more, and a doubtful construct is never hidden from the deny rules.

use std::ops::Range;

use super::builtin::{skip_wrapper, wrapper};
use super::*;

/// One word with its quotes removed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Word {
    pub text: String,
    /// Part of it was quoted.
    pub quoted: bool,
    /// All of it is one single-quoted string (its text is verbatim).
    pub single: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Heredoc {
    pub delim: String,
    /// The body and its terminator line, as bytes of the source.
    pub body: Option<Range<usize>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Tok {
    Word(Word),
    /// `;` `&&` `||` `&` and a line break.
    Seq,
    Pipe,
    Open,
    Close,
    /// A redirection operator with its file descriptor (`2>`, `>>`, `<`).
    Redir(String),
    Heredoc(Heredoc),
}

struct Lexer<'a> {
    src: &'a str,
    cs: Vec<(usize, char)>,
    i: usize,
    heredocs: bool,
    toks: Vec<Tok>,
    /// Heredocs waiting for their body at the next line break, as indexes into
    /// `toks`, with whether the terminator may be indented by tabs.
    pending: Vec<(usize, bool)>,
}

#[derive(Default)]
struct WordBuf {
    text: String,
    quoted: bool,
    /// Nothing but one single-quoted string so far.
    single: bool,
}

/// Tokens of `src`. With `heredocs`, `<<WORD` takes the following lines up to
/// its terminator as a body that is not tokenized; without, `<<` is a plain
/// redirection and the lines are read as commands.
pub(crate) fn lex(src: &str, heredocs: bool) -> Vec<Tok> {
    let mut l = Lexer {
        src,
        cs: src.char_indices().collect(),
        i: 0,
        heredocs,
        toks: Vec::new(),
        pending: Vec::new(),
    };
    l.run();
    l.toks
}

impl Lexer<'_> {
    fn peek(&self, k: usize) -> Option<char> {
        self.cs.get(self.i + k).map(|c| c.1)
    }

    fn byte(&self, i: usize) -> usize {
        self.cs.get(i).map_or(self.src.len(), |c| c.0)
    }

    fn flush(&mut self, cur: &mut Option<WordBuf>) {
        if let Some(w) = cur.take() {
            self.toks.push(Tok::Word(Word {
                text: w.text,
                quoted: w.quoted,
                single: w.single,
            }));
        }
    }

    /// The raw text from the opener at `self.i` (`$(`, `<(`, `>(`) to its
    /// matching parenthesis, quotes inside respected. An unclosed one runs to
    /// the end.
    fn balanced(&mut self) -> String {
        let start = self.i;
        self.i += 2;
        let mut depth = 1;
        while let Some(c) = self.peek(0) {
            self.i += 1;
            match c {
                '\\' => self.i += 1,
                '\'' => {
                    while let Some(q) = self.peek(0) {
                        self.i += 1;
                        if q == '\'' {
                            break;
                        }
                    }
                }
                '"' => {
                    while let Some(q) = self.peek(0) {
                        self.i += 1;
                        if q == '\\' {
                            self.i += 1;
                        } else if q == '"' {
                            break;
                        }
                    }
                }
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                _ => {}
            }
        }
        let end = self.i.min(self.cs.len());
        self.src[self.byte(start)..self.byte(end)].to_owned()
    }

    /// The raw text from the opening delimiter at `self.i` to the next `close`.
    fn until(&mut self, close: char) -> String {
        let start = self.i;
        self.i += 1;
        while let Some(c) = self.peek(0) {
            self.i += 1;
            if c == '\\' {
                self.i += 1;
            } else if c == close {
                break;
            }
        }
        let end = self.i.min(self.cs.len());
        self.src[self.byte(start)..self.byte(end)].to_owned()
    }

    fn run(&mut self) {
        let mut cur: Option<WordBuf> = None;
        while let Some(c) = self.peek(0) {
            match c {
                // Any Unicode space splits: a guard reads more words, not fewer.
                _ if c != '\n' && c.is_whitespace() => {
                    self.flush(&mut cur);
                    self.i += 1;
                }
                '\n' => {
                    self.flush(&mut cur);
                    self.toks.push(Tok::Seq);
                    self.i += 1;
                    self.read_bodies();
                }
                '\\' => match self.peek(1) {
                    Some('\n') => self.i += 2,
                    Some('\r') if self.peek(2) == Some('\n') => self.i += 3,
                    Some(n) => {
                        let w = cur.get_or_insert_with(WordBuf::default);
                        // `C:\Users\u` is a path, where a shell would drop the
                        // backslashes: keeping them reads the same path.
                        if n.is_ascii_alphanumeric() {
                            w.text.push('\\');
                        }
                        w.text.push(n);
                        w.single = false;
                        self.i += 2;
                    }
                    None => self.i += 1,
                },
                '\'' => {
                    let fresh = cur.is_none();
                    let w = cur.get_or_insert_with(WordBuf::default);
                    w.single = fresh;
                    w.quoted = true;
                    self.i += 1;
                    while let Some(q) = self.peek(0) {
                        self.i += 1;
                        if q == '\'' {
                            break;
                        }
                        w.text.push(q);
                    }
                    // A single-quoted string followed by more is not verbatim
                    // as a whole; `single` only survives to the flush when
                    // nothing was added after it.
                    if matches!(self.peek(0), Some(n) if !n.is_whitespace() && !"|&;()<>".contains(n))
                    {
                        w.single = false;
                    }
                }
                '"' => {
                    let w = cur.get_or_insert_with(WordBuf::default);
                    w.quoted = true;
                    w.single = false;
                    self.i += 1;
                    let mut buf = String::new();
                    while let Some(q) = self.peek(0) {
                        match q {
                            '"' => {
                                self.i += 1;
                                break;
                            }
                            '\\' => {
                                match self.peek(1) {
                                    Some(n @ ('"' | '\\' | '$' | '`')) => buf.push(n),
                                    Some('\n') => {}
                                    Some(n) => {
                                        buf.push('\\');
                                        buf.push(n);
                                    }
                                    None => {}
                                }
                                self.i += 2;
                            }
                            '$' if self.peek(1) == Some('(') => {
                                let b = self.balanced();
                                buf.push_str(&b);
                            }
                            '`' => {
                                let b = self.until('`');
                                buf.push_str(&b);
                            }
                            _ => {
                                buf.push(q);
                                self.i += 1;
                            }
                        }
                    }
                    if let Some(w) = cur.as_mut() {
                        w.text.push_str(&buf);
                    }
                }
                '$' if self.peek(1) == Some('(') => {
                    let b = self.balanced();
                    let w = cur.get_or_insert_with(WordBuf::default);
                    w.text.push_str(&b);
                    w.single = false;
                }
                '$' if self.peek(1) == Some('{') => {
                    let b = self.until('}');
                    let w = cur.get_or_insert_with(WordBuf::default);
                    w.text.push_str(&b);
                    w.single = false;
                }
                '`' => {
                    let b = self.until('`');
                    let w = cur.get_or_insert_with(WordBuf::default);
                    w.text.push_str(&b);
                    w.single = false;
                }
                '#' if cur.is_none() => {
                    while self.peek(0).is_some_and(|n| n != '\n') {
                        self.i += 1;
                    }
                }
                ';' => {
                    self.flush(&mut cur);
                    self.i += if self.peek(1) == Some(';') { 2 } else { 1 };
                    self.toks.push(Tok::Seq);
                }
                '&' if self.peek(1) == Some('>') => {
                    self.flush(&mut cur);
                    let n = if self.peek(2) == Some('>') { 3 } else { 2 };
                    let op: String = (0..n).filter_map(|k| self.peek(k)).collect();
                    self.i += n;
                    self.toks.push(Tok::Redir(op));
                }
                '&' => {
                    self.flush(&mut cur);
                    self.i += if self.peek(1) == Some('&') { 2 } else { 1 };
                    self.toks.push(Tok::Seq);
                }
                '|' => {
                    self.flush(&mut cur);
                    match self.peek(1) {
                        Some('|') => {
                            self.i += 2;
                            self.toks.push(Tok::Seq);
                        }
                        Some('&') => {
                            self.i += 2;
                            self.toks.push(Tok::Pipe);
                        }
                        _ => {
                            self.i += 1;
                            self.toks.push(Tok::Pipe);
                        }
                    }
                }
                '(' => {
                    self.flush(&mut cur);
                    self.i += 1;
                    self.toks.push(Tok::Open);
                }
                ')' => {
                    self.flush(&mut cur);
                    self.i += 1;
                    self.toks.push(Tok::Close);
                }
                '<' | '>' if self.peek(1) == Some('(') => {
                    let b = self.balanced();
                    let w = cur.get_or_insert_with(WordBuf::default);
                    w.text.push_str(&b);
                    w.single = false;
                }
                '<' | '>' => {
                    // `2>file`: the digits are the descriptor of the operator.
                    let fd = match &cur {
                        Some(w) if !w.quoted && w.text.chars().all(|d| d.is_ascii_digit()) => {
                            cur.take().map(|w| w.text)
                        }
                        _ => None,
                    };
                    self.flush(&mut cur);
                    self.redirect(fd.unwrap_or_default());
                }
                _ => {
                    let w = cur.get_or_insert_with(WordBuf::default);
                    w.text.push(c);
                    w.single = false;
                    self.i += 1;
                }
            }
        }
        self.flush(&mut cur);
    }

    /// A redirection operator at `self.i`; for a heredoc, its delimiter too.
    fn redirect(&mut self, fd: String) {
        let c = self.peek(0).unwrap_or('<');
        let two = self.peek(1);
        let (op, n) = match (c, two, self.peek(2)) {
            ('<', Some('<'), Some('<')) => ("<<<", 3),
            ('<', Some('<'), Some('-')) => ("<<-", 3),
            ('<', Some('<'), _) => ("<<", 2),
            ('>', Some('>'), _) => (">>", 2),
            ('>', Some('&'), _) => (">&", 2),
            ('>', Some('|'), _) => (">|", 2),
            ('<', Some('&'), _) => ("<&", 2),
            ('<', Some('>'), _) => ("<>", 2),
            ('>', ..) => (">", 1),
            _ => ("<", 1),
        };
        let at = self.i;
        self.i += n;
        if self.heredocs && (op == "<<" || op == "<<-") {
            if let Some(delim) = self.delimiter() {
                self.toks.push(Tok::Heredoc(Heredoc { delim, body: None }));
                self.pending.push((self.toks.len() - 1, op == "<<-"));
                return;
            }
            // `1 << 2`, `$((a<<b))`: not a heredoc.
            self.i = at + n;
        }
        self.toks.push(Tok::Redir(format!("{fd}{op}")));
    }

    /// The delimiter word after `<<`, unquoted; None if the text is not one (a
    /// number or an operator follows: a bit shift).
    fn delimiter(&mut self) -> Option<String> {
        let save = self.i;
        while matches!(self.peek(0), Some(' ' | '\t')) {
            self.i += 1;
        }
        let first = self.peek(0)?;
        if !(first.is_ascii_alphabetic() || matches!(first, '_' | '\'' | '"' | '\\')) {
            self.i = save;
            return None;
        }
        let mut d = String::new();
        while let Some(c) = self.peek(0) {
            match c {
                '\'' => {
                    self.i += 1;
                    while let Some(q) = self.peek(0) {
                        self.i += 1;
                        if q == '\'' {
                            break;
                        }
                        d.push(q);
                    }
                }
                '"' => {
                    self.i += 1;
                    while let Some(q) = self.peek(0) {
                        self.i += 1;
                        if q == '"' {
                            break;
                        }
                        d.push(q);
                    }
                }
                '\\' => {
                    if let Some(n) = self.peek(1) {
                        d.push(n);
                    }
                    self.i += 2;
                }
                c if c.is_whitespace() || ";&|()<>".contains(c) => break,
                c => {
                    d.push(c);
                    self.i += 1;
                }
            }
        }
        (!d.is_empty()).then_some(d)
    }

    /// After a line break: the bodies of the heredocs of the line, in order.
    fn read_bodies(&mut self) {
        for (tok, tabs) in std::mem::take(&mut self.pending) {
            let Tok::Heredoc(h) = &self.toks[tok] else {
                continue;
            };
            let delim = h.delim.clone();
            let start = self.byte(self.i);
            let mut end = self.src.len();
            while self.i < self.cs.len() {
                let line_start = self.byte(self.i);
                let mut j = self.i;
                while j < self.cs.len() && self.cs[j].1 != '\n' {
                    j += 1;
                }
                let line_end = self.byte(j);
                let line = self.src[line_start..line_end].trim_end_matches('\r');
                let line = if tabs {
                    line.trim_start_matches('\t')
                } else {
                    line
                };
                self.i = (j + 1).min(self.cs.len());
                if line == delim {
                    end = self.byte(self.i);
                    break;
                }
            }
            if let Tok::Heredoc(h) = &mut self.toks[tok] {
                h.body = Some(start..end);
            }
        }
    }
}

// --- Stages -------------------------------------------------------------------

/// One command of a pipeline: its words, redirections and heredocs.
#[derive(Debug, Default)]
pub(crate) struct Stage {
    pub words: Vec<Word>,
    /// `(operator, target)`, the target being the word after it.
    pub redirs: Vec<(String, Option<Word>)>,
    /// Indexes into the token list.
    pub heredocs: Vec<usize>,
}

/// The tokens as pipelines: split at `;`, `&&`, `||`, `&` and line breaks,
/// then at `|`. Parentheses do not split, so `(curl x).Content | iex` stays
/// one pipeline.
pub(crate) fn pipelines(toks: &[Tok]) -> Vec<Vec<Stage>> {
    let mut out: Vec<Vec<Stage>> = Vec::new();
    let mut line: Vec<Stage> = Vec::new();
    let mut cur = Stage::default();
    let mut i = 0;
    while i < toks.len() {
        match &toks[i] {
            Tok::Word(w) => cur.words.push(w.clone()),
            Tok::Redir(op) => {
                let target = match toks.get(i + 1) {
                    Some(Tok::Word(w)) => {
                        i += 1;
                        Some(w.clone())
                    }
                    _ => None,
                };
                cur.redirs.push((op.clone(), target));
            }
            Tok::Heredoc(_) => cur.heredocs.push(i),
            Tok::Open | Tok::Close => {}
            Tok::Pipe => line.push(std::mem::take(&mut cur)),
            Tok::Seq => {
                line.push(std::mem::take(&mut cur));
                out.push(std::mem::take(&mut line));
            }
        }
        i += 1;
    }
    line.push(cur);
    out.push(line);
    out
}

fn is_assignment(w: &str) -> bool {
    w.split_once('=').is_some_and(|(n, _)| {
        !n.is_empty()
            && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            && !n.starts_with(|c: char| c.is_ascii_digit())
    })
}

const SHELLS: [&str; 10] = [
    "sh", "bash", "zsh", "dash", "ksh", "ash", "fish", "csh", "tcsh", "busybox",
];
const POWERSHELLS: [&str; 3] = ["pwsh", "powershell", "cmd"];

/// An interpreter's name without its version (`python3.11` is `python`).
fn interpreter(name: &str) -> Option<&str> {
    let base = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    (matches!(
        base,
        "python" | "pypy" | "node" | "nodejs" | "deno" | "bun" | "perl" | "ruby" | "php" | "lua"
    ) || name == "rscript")
        .then_some(base)
}

fn is_interpreter(name: &str) -> bool {
    interpreter(name).is_some()
}

/// The program of a stage after assignments and wrappers (`sudo`, `env`,
/// `timeout 5`, ...), lower-case, and the words after it. Shells are not
/// unwrapped: `bash -c` is the program.
pub(crate) fn program(words: &[Word]) -> Option<(String, &[Word])> {
    let mut i = 0;
    while words.get(i).is_some_and(|w| is_assignment(&w.text)) {
        i += 1;
    }
    loop {
        let name = prog_name(&words.get(i)?.text, true);
        if SHELLS.contains(&name.as_str()) || POWERSHELLS.contains(&name.as_str()) {
            break;
        }
        let Some(valued) = wrapper(&name) else { break };
        let texts: Vec<&str> = words.iter().map(|w| w.text.as_str()).collect();
        let next = skip_wrapper(&texts, i + 1, valued);
        if next >= words.len() {
            return Some((name, &words[i + 1..]));
        }
        i = next;
        while words.get(i).is_some_and(|w| is_assignment(&w.text)) {
            i += 1;
        }
    }
    let w = words.get(i)?;
    Some((prog_name(&w.text, true), &words[i + 1..]))
}

/// How a stage treats its stdin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stdin {
    /// It runs what it reads.
    Runs,
    /// It reads it as data.
    Data,
    /// Not known: treated like `Runs` where that is the safe side.
    Unknown,
}

/// Programs that read stdin as data (a file to write, a message, a filter).
const DATA_SINKS: &[&str] = &[
    "cat",
    "tee",
    "git",
    "gh",
    "curl",
    "wget",
    "echo",
    "printf",
    "grep",
    "egrep",
    "fgrep",
    "rg",
    "sed",
    "awk",
    "gawk",
    "jq",
    "yq",
    "cut",
    "sort",
    "uniq",
    "wc",
    "head",
    "tail",
    "diff",
    "patch",
    "base64",
    "tr",
    "tac",
    "less",
    "more",
    "nl",
    "fold",
    "fmt",
    "column",
    "xxd",
    "openssl",
    "gpg",
    "age",
    "helm",
    "terraform",
    "tofu",
    "mail",
    "logger",
    "true",
];

/// Whether `args` hold a shell or interpreter name or a container verb that
/// runs a command.
fn runs_in_container(args: &[Word]) -> bool {
    args.iter().any(|a| {
        let n = prog_name(&a.text, true);
        SHELLS.contains(&n.as_str())
            || POWERSHELLS.contains(&n.as_str())
            || is_interpreter(&n)
            || matches!(n.as_str(), "exec" | "run" | "debug" | "attach")
    })
}

/// Whether `args` of a shell or interpreter leave it reading its script from
/// stdin: no code flag (`-c`, `-e`, `-m`) and no script file, or `-` or `-s`.
/// With `c_counts`, a shell's `-c` still counts as running stdin (the
/// conservative reading of a heredoc); a pipe sets it false, since `bash -c
/// '...'` does not read what is piped to it.
fn reads_script_from_stdin(name: &str, args: &[Word], c_counts: bool) -> bool {
    let shell = SHELLS.contains(&name);
    let base = interpreter(name).unwrap_or(name);
    let (code_flags, valued): (&[char], &[&str]) = match base {
        _ if shell => (&['c'], &["-o", "+o", "-O", "+O", "--rcfile", "--init-file"]),
        "python" | "pypy" => (&['c', 'm'], &["-W", "-X", "-Q"]),
        "perl" => (&['e', 'E'], &["-I"]),
        "node" | "nodejs" | "bun" | "deno" => (&['e', 'p'], &["-r", "--require"]),
        "ruby" => (&['e'], &["-I", "-r"]),
        "php" => (&['r'], &[]),
        _ => (&['e'], &[]),
    };
    let mut s_flag = false;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].text.as_str();
        if a == "-" {
            return true;
        }
        if a == "--" {
            // What follows is a script file, unless `-s` made it arguments.
            return s_flag || i + 1 >= args.len();
        }
        if let Some(long) = a.strip_prefix("--") {
            if matches!(long, "eval" | "print" | "command" | "execute") {
                return shell && c_counts;
            }
        } else if let Some(f) = a.strip_prefix('-') {
            if valued.contains(&a) {
                i += 2;
                continue;
            }
            s_flag |= shell && f.contains('s');
            if f.contains(code_flags) {
                return shell && c_counts;
            }
        } else {
            // A script file: stdin is data (`bash -s x` takes arguments).
            return s_flag;
        }
        i += 1;
    }
    true
}

/// Whether the stage reads stdin and runs it, for a heredoc (`conservative`:
/// any shell counts, `-c` included) or for a pipe.
pub(crate) fn stdin_use(words: &[Word], conservative: bool) -> Stdin {
    let Some((name, args)) = program(words) else {
        return Stdin::Unknown;
    };
    let name = name.as_str();
    if POWERSHELLS.contains(&name) {
        return if conservative {
            Stdin::Runs
        } else {
            Stdin::Unknown
        };
    }
    if SHELLS.contains(&name) || is_interpreter(name) {
        return if reads_script_from_stdin(name, args, conservative) {
            Stdin::Runs
        } else {
            Stdin::Data
        };
    }
    match name {
        "iex" | "invoke-expression" | "ssh" | "autossh" | "sftp" | "ftp" | "psql" | "mysql"
        | "mariadb" | "sqlite3" | "sqlcmd" | "mongosh" | "redis-cli" | "cqlsh" | "at" | "batch"
        | "crontab" => Stdin::Runs,
        "source" | "." => {
            if args
                .iter()
                .any(|a| matches!(a.text.as_str(), "-" | "/dev/stdin" | "/proc/self/fd/0"))
            {
                Stdin::Runs
            } else {
                Stdin::Unknown
            }
        }
        "docker" | "podman" | "kubectl" | "nerdctl" | "oc" => {
            if runs_in_container(args) {
                Stdin::Runs
            } else {
                Stdin::Data
            }
        }
        n if DATA_SINKS.contains(&n) => Stdin::Data,
        _ => Stdin::Unknown,
    }
}

/// Whether `stage` runs the file `target` (as a program, or as the script of
/// a shell or interpreter, or by `source`).
fn runs_file(stage: &Stage, target: &str) -> bool {
    let same = |w: &str| {
        let t = |s: &str| s.trim_start_matches("./").replace('\\', "/");
        t(w) == t(target)
    };
    let Some((name, args)) = program(&stage.words) else {
        return false;
    };
    let first = stage
        .words
        .iter()
        .find(|w| !is_assignment(&w.text))
        .map_or("", |w| w.text.as_str());
    same(first)
        || ((SHELLS.contains(&name.as_str())
            || POWERSHELLS.contains(&name.as_str())
            || is_interpreter(&name)
            || matches!(name.as_str(), "source" | "." | "exec"))
            && args.iter().any(|a| same(&a.text)))
}

/// The command with the bodies of heredocs removed that feed nothing that
/// runs them (`cat > f <<EOF`, `git commit -F - <<EOF`, `tee`, `python -c
/// '...' <<EOF`). Bodies stay when the heredoc, or a later stage of its
/// pipeline, runs stdin (`bash`, `ssh`, `psql`, `python -`), when the program
/// is not known to read stdin as data, when the file it writes is run later in
/// the same command, and when the heredoc is not found by this small lexer (a
/// quoted text, `$(...)`). A missing terminator makes the body run to the end,
/// as in a shell.
pub(crate) fn executed(command: &str) -> String {
    if !command.contains("<<") {
        return command.to_owned();
    }
    let toks = lex(command, true);
    let lines = pipelines(&toks);
    let mut cuts: Vec<Range<usize>> = Vec::new();
    for line in &lines {
        for (si, stage) in line.iter().enumerate() {
            if stage.heredocs.is_empty() {
                continue;
            }
            // This stage and the ones after it in the pipeline, all of which
            // must be known to read stdin as data.
            let data = line[si..]
                .iter()
                .all(|s| stdin_use(&s.words, true) == Stdin::Data);
            if !data || writes_then_runs(&lines, stage) {
                continue;
            }
            for &h in &stage.heredocs {
                if let Tok::Heredoc(Heredoc {
                    body: Some(range), ..
                }) = &toks[h]
                {
                    cuts.push(range.clone());
                }
            }
        }
    }
    if cuts.is_empty() {
        return command.to_owned();
    }
    cuts.sort_by_key(|r| r.start);
    let mut out = String::with_capacity(command.len());
    let mut at = 0;
    for r in cuts {
        if r.start < at {
            continue;
        }
        out.push_str(&command[at..r.start]);
        at = r.end;
    }
    out.push_str(&command[at..]);
    out
}

/// Whether a file `stage` writes (`> f`, `tee f`) is run by a stage of the
/// command.
fn writes_then_runs(lines: &[Vec<Stage>], stage: &Stage) -> bool {
    let mut targets: Vec<&str> = stage
        .redirs
        .iter()
        .filter(|(op, _)| op.contains('>') && !op.contains('&'))
        .filter_map(|(_, t)| t.as_ref().map(|t| t.text.as_str()))
        .collect();
    if let Some((name, args)) = program(&stage.words)
        && name == "tee"
    {
        targets.extend(
            args.iter()
                .map(|a| a.text.as_str())
                .filter(|a| !a.starts_with('-')),
        );
    }
    targets.iter().any(|t| {
        lines
            .iter()
            .flatten()
            .any(|s| !std::ptr::eq(s, stage) && runs_file(s, t))
    })
}

/// Programs that only print, search or record their words.
const TEXT_PROGRAMS: [&str; 8] = [
    "echo", "printf", "grep", "egrep", "fgrep", "rg", "ag", "ack",
];

/// Programs and flags that run the text they are given, or text another stage
/// wrote; a command with one of them keeps all its words.
fn runs_text(name: &str) -> bool {
    SHELLS.contains(&name)
        || POWERSHELLS.contains(&name)
        || is_interpreter(name)
        || matches!(
            name,
            "eval"
                | "xargs"
                | "ssh"
                | "source"
                | "."
                | "exec"
                | "watch"
                | "parallel"
                | "su"
                | "at"
                | "batch"
                | "sudoedit"
                | "start-process"
                | "invoke-expression"
                | "iex"
                | "invoke-command"
        )
}

/// The command with the quoted words of printing and recording commands
/// blanked: `echo "run terraform destroy"`, `rg "kubectl delete" docs/`,
/// `git commit -m "why git push --force is banned"`. A rule that reads
/// what executes must not fire on words that only get printed, searched for or
/// stored. Only a quoted word with a blank in it is blanked, and only when the
/// whole command runs no shell, interpreter, `eval`, `xargs` or `ssh`, has no
/// substitution, no heredoc, and writes no file that it runs later. Anything
/// the lexer or the search for the quoted text does not take in exactly stays.
pub(crate) fn without_text_args(command: &str) -> String {
    if !command.contains(['\'', '"'])
        || command.contains("$(")
        || command.contains('`')
        || command.contains("<<")
        || command.contains("<(")
        || command.contains("${")
    {
        return command.to_owned();
    }
    let toks = lex(command, false);
    let lines = pipelines(&toks);
    let mut words: Vec<&str> = Vec::new();
    for line in &lines {
        for stage in line {
            let Some((name, args)) = program(&stage.words) else {
                continue;
            };
            if runs_text(&name)
                || (name == "find"
                    && args
                        .iter()
                        .any(|a| a.text.starts_with("-exec") || a.text == "-ok"))
            {
                return command.to_owned();
            }
            let free_text = TEXT_PROGRAMS.contains(&name.as_str())
                || (name == "git"
                    && args
                        .iter()
                        .any(|a| matches!(a.text.as_str(), "commit" | "tag" | "notes")))
                || (name == "gh"
                    && args
                        .iter()
                        .any(|a| matches!(a.text.as_str(), "create" | "comment" | "edit")));
            if free_text && !writes_then_runs(&lines, stage) {
                words.extend(
                    args.iter()
                        .filter(|a| a.quoted && a.text.contains(char::is_whitespace))
                        .map(|a| a.text.as_str()),
                );
            }
        }
    }
    let mut out = String::with_capacity(command.len());
    let mut at = 0;
    for w in words {
        let found = ['"', '\'']
            .iter()
            .filter_map(|q| {
                let lit = format!("{q}{w}{q}");
                command[at..].find(&lit).map(|i| (at + i, lit.len()))
            })
            .min();
        if let Some((i, n)) = found {
            out.push_str(&command[at..i]);
            out.push_str("\"_\"");
            at = i + n;
        }
    }
    out.push_str(&command[at..]);
    out
}

// --- sudo of a read-only command ---------------------------------------------

/// Whether `command` has a `sudo` or `doas` and every one of them runs a
/// read-only command (`ls`, `cat`, `journalctl`, `systemctl status`, `docker ps`
/// ...). A `sudo` the small reader cannot place (inside a quoted string) or
/// that runs anything else, or no command at all (`sudo -i`), is not.
pub(crate) fn sudo_read_only(command: &str) -> bool {
    let mut seen = false;
    for seg in SEGMENT_SPLIT.split(command) {
        let toks: Vec<&str> = seg
            .split_whitespace()
            .map(|t| t.trim_matches(['"', '\'']))
            .collect();
        let at = toks
            .iter()
            .position(|t| matches!(prog_name(t, true).as_str(), "sudo" | "doas"));
        let Some(i) = at else {
            if seg.contains("sudo") || seg.contains("doas") {
                return false;
            }
            continue;
        };
        let name = prog_name(toks[i], true);
        let Some(valued) = wrapper(&name) else {
            return false;
        };
        let j = skip_wrapper(&toks, i + 1, valued);
        // Another word that names sudo later in the segment.
        if toks[j.min(toks.len())..]
            .iter()
            .any(|t| matches!(prog_name(t, true).as_str(), "sudo" | "doas"))
            || toks.get(j).is_none()
            || !read_only_command(&toks[j..])
        {
            return false;
        }
        seen = true;
    }
    seen
}

/// Whether the command in `w` only reads.
fn read_only_command(w: &[&str]) -> bool {
    let name = prog_name(w[0], true);
    let rest = &w[1..];
    let has = |s: &str| rest.contains(&s);
    let mut subs = rest.iter().filter(|a| !a.starts_with('-'));
    let sub = subs.next().copied().unwrap_or("");
    let sub2 = subs.next().copied().unwrap_or("");
    let listing = |s: &str| {
        matches!(
            s,
            "ls" | "list" | "ps" | "inspect" | "logs" | "show" | "status"
        )
    };
    match name.as_str() {
        "ls" | "cat" | "head" | "tail" | "less" | "more" | "stat" | "file" | "df" | "du" | "ps"
        | "ss" | "netstat" | "lsof" | "dmesg" | "id" | "whoami" | "uname" | "uptime" | "free"
        | "lsblk" | "blkid" | "lscpu" | "lsmod" | "lspci" | "lsusb" | "hostname" | "date"
        | "pwd" | "which" | "wc" | "grep" | "egrep" | "fgrep" | "rg" | "readlink" | "realpath"
        | "md5sum" | "sha256sum" | "w" | "who" | "last" | "getent" | "lvs" | "vgs" | "pvs"
        | "tree" | "du.exe" => true,
        "find" => !rest.iter().any(|a| {
            matches!(
                *a,
                "-delete"
                    | "-exec"
                    | "-execdir"
                    | "-ok"
                    | "-okdir"
                    | "-fprint"
                    | "-fprintf"
                    | "-fls"
            )
        }),
        "journalctl" => !rest.iter().any(|a| {
            a.starts_with("--vacuum")
                || matches!(*a, "--rotate" | "--flush" | "--sync" | "--relinquish-var")
        }),
        "systemctl" => matches!(
            sub,
            "status"
                | "is-active"
                | "is-enabled"
                | "is-failed"
                | "list-units"
                | "list-unit-files"
                | "list-timers"
                | "list-sockets"
                | "show"
                | "cat"
                | "list-dependencies"
        ),
        // `--format '{{.Config.Env}}'` prints the secrets of a container.
        "docker" | "podman" if rest.iter().any(|a| a.contains(".Env")) => false,
        "docker" | "podman" => {
            matches!(
                sub,
                "ps" | "images"
                    | "inspect"
                    | "logs"
                    | "stats"
                    | "info"
                    | "version"
                    | "top"
                    | "port"
                    | "diff"
                    | "history"
            ) || (matches!(
                sub,
                "service"
                    | "container"
                    | "image"
                    | "network"
                    | "volume"
                    | "node"
                    | "stack"
                    | "compose"
                    | "swarm"
            ) && listing(sub2))
        }
        "kubectl" => matches!(
            sub,
            "get"
                | "describe"
                | "logs"
                | "top"
                | "version"
                | "cluster-info"
                | "api-resources"
                | "explain"
        ),
        "ip" => {
            matches!(
                sub,
                "addr" | "address" | "a" | "link" | "l" | "route" | "r" | "neigh" | "rule"
            ) && !rest.iter().any(|a| {
                matches!(
                    *a,
                    "add" | "del" | "delete" | "set" | "flush" | "change" | "replace" | "append"
                )
            })
        }
        "crontab" => has("-l"),
        "git" => {
            let mut words = rest.iter();
            let mut sub = "";
            while let Some(w) = words.next() {
                if matches!(*w, "-C" | "-c") {
                    words.next();
                } else if !w.starts_with('-') {
                    sub = w;
                    break;
                }
            }
            matches!(
                sub,
                "status"
                    | "log"
                    | "diff"
                    | "show"
                    | "rev-parse"
                    | "ls-files"
                    | "describe"
                    | "blame"
                    | "shortlog"
                    | "ls-remote"
            )
        }
        "smartctl" => !rest.iter().any(|a| {
            a.starts_with("-s")
                || a.starts_with("-t")
                || a.starts_with("--set")
                || a.starts_with("--test")
                || matches!(*a, "-X" | "-C")
        }),
        "ufw" => sub == "status",
        "iptables" | "ip6tables" => has("-L") || has("-S") || has("--list"),
        "nft" => sub == "list",
        "zfs" | "zpool" => matches!(sub, "list" | "status" | "get" | "iostat" | "history"),
        "wg" => sub == "show",
        "dpkg" => has("-l") || has("-L") || has("-s") || has("--list"),
        _ => false,
    }
}

// --- pipe-to-shell ------------------------------------------------------------

const FETCHERS: [&str; 6] = [
    "curl",
    "wget",
    "iwr",
    "irm",
    "invoke-webrequest",
    "invoke-restmethod",
];

/// A word that holds a fetch inside a command substitution: `$(curl ...)`.
static SUBST_FETCH: LazyLock<Regex> = LazyLock::new(|| {
    builtin_regex(r"(?i)(?:\$\(|`)\s*(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b")
});

fn fetches(stage: &Stage) -> bool {
    program(&stage.words).is_some_and(|(n, _)| FETCHERS.contains(&n.as_str()))
        || stage.words.iter().any(|w| SUBST_FETCH.is_match(&w.text))
}

/// Whether the command pipes a fetch (`curl`, `wget`, `iwr`, ...), directly or
/// through other stages, into a stage that runs its stdin as a script: a shell
/// without `-c` and without a script file (`bash`, `bash -s`, `sh -`),
/// `python`, `perl`, `ruby` or `node` without code or file (or with `-`),
/// `iex`. `bash -c '...'`, `python -c '...'`, `python3 script.py` and `jq` read
/// the body as data. Quoted words that hold a pipe are read as scripts too
/// (`ssh host "curl x | sh"`).
pub(crate) fn pipe_to_shell(command: &str) -> bool {
    fn scan(command: &str, depth: u8) -> bool {
        // Bodies are tokenized: what remains of a heredoc here feeds a runner.
        let toks = lex(command, false);
        for line in pipelines(&toks) {
            let mut fetched = false;
            for stage in &line {
                if fetched && stdin_use(&stage.words, false) == Stdin::Runs {
                    return true;
                }
                fetched |= fetches(stage);
            }
        }
        depth < 3
            && toks.iter().any(|t| {
                matches!(t, Tok::Word(w) if w.quoted && w.text.contains('|') && w.text.contains(char::is_whitespace) && scan(&w.text, depth + 1))
            })
    }
    scan(command, 0)
}

#[cfg(test)]
mod tests;
