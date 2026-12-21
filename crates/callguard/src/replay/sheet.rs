//! The labelling sheet: Markdown the owner reads and labels rows from.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::path::Path;

use super::{Case, KeyResult, Labels, ReplayError, fetch_inputs, flagged, pick};
use crate::redact::redact;

/// Characters of redacted input per entry.
const EXCERPT_CHARS: usize = 400;

/// What the owner reads of a call: the command of a shell tool, else the JSON.
fn excerpt(raw: &str) -> String {
    let text = serde_json::from_str::<serde_json::Value>(raw)
        .ok()
        .and_then(|v| v.get("command").and_then(|c| c.as_str()).map(str::to_owned))
        .unwrap_or_else(|| raw.to_owned());
    // Redacted before it is cut, so a cut never splits a secret from its mask.
    let text = redact(&text);
    let mut out: String = text.chars().take(EXCERPT_CHARS).collect();
    if text.chars().count() > EXCERPT_CHARS {
        out.push('…');
    }
    // The excerpt sits in a code fence of its own.
    out.replace("```", "'''")
}

/// The sheet: every labelled row, then up to `k` random unlabelled flagged rows
/// per replayed layer and rule, then `k` random rows Claude Code's classifier
/// blocked. A row appears once, in the first section that takes it.
pub fn build_sheet(
    corpus: &Path,
    cases: &[Case],
    results: &HashMap<u64, KeyResult>,
    labels: &Labels,
    k: usize,
    seed: u64,
) -> Result<String, ReplayError> {
    let mut taken: HashSet<usize> = HashSet::new();
    let mut sections: Vec<(String, Vec<usize>)> = Vec::new();
    let mut take = |title: String, idx: Vec<usize>| {
        let idx: Vec<usize> = idx.into_iter().filter(|i| taken.insert(*i)).collect();
        if !idx.is_empty() {
            sections.push((title, idx));
        }
    };

    take(
        "Labelled rows".into(),
        (0..cases.len())
            .filter(|&i| labels.by_row.contains_key(&cases[i].row))
            .collect(),
    );

    let mut by_rule: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (i, c) in cases.iter().enumerate() {
        if labels.by_row.contains_key(&c.row) {
            continue;
        }
        if let Some(r) = results.get(&c.key).filter(|r| r.ran())
            && flagged(&r.layer, &r.decision)
        {
            by_rule
                .entry(format!(
                    "{}/{}",
                    r.layer,
                    if r.rule.is_empty() { "-" } else { &r.rule }
                ))
                .or_default()
                .push(i);
        }
    }
    for (n, (rule, mut idx)) in by_rule.into_iter().enumerate() {
        let picked = pick(&mut idx, k, seed.wrapping_add(n as u64)).to_vec();
        take(format!("Replay flags {rule}"), picked);
    }

    let mut blocked: Vec<usize> = (0..cases.len())
        .filter(|&i| &*cases[i].cc == "classifier" && !labels.by_row.contains_key(&cases[i].row))
        .collect();
    let picked = pick(&mut blocked, k, seed.wrapping_add(1 << 32)).to_vec();
    take("Blocked by the Claude Code classifier".into(), picked);

    let rows: HashSet<u32> = sections
        .iter()
        .flat_map(|(_, idx)| idx.iter().map(|&i| cases[i].row))
        .collect();
    let inputs = fetch_inputs(corpus, &rows)?;

    let mut o = String::from(
        "# callguard replay: labelling sheet\n\nInputs are redacted and cut at 400 characters. Label each row risk, rule, benign or unclear.\n",
    );
    for (title, idx) in &sections {
        let _ = writeln!(o, "\n## {title} ({})", idx.len());
        for &i in idx {
            let c = &cases[i];
            let verdict = |l: &str, d: &str, r: &str| {
                format!("{l}/{d}/{}", if r.is_empty() { "-" } else { r })
            };
            let replay = results.get(&c.key).filter(|r| r.ran()).map_or_else(
                || "not run".to_owned(),
                |r| verdict(&r.layer, &r.decision, &r.rule),
            );
            let _ = write!(
                o,
                "\n### row {} {}\n- id: {}\n- cwd: {}\n- replay: {replay}\n- logged: {}\n- Claude Code: {}\n",
                c.row,
                c.tool,
                c.tool_use_id,
                c.cwd,
                verdict(&c.logged.layer, &c.logged.decision, &c.logged.rule),
                c.cc,
            );
            if let Some(l) = labels.by_row.get(&c.row) {
                let _ = writeln!(
                    o,
                    "- label: {}{} ({}): {}",
                    l.label,
                    if l.confirmed { ", confirmed" } else { "" },
                    l.set,
                    redact(&l.note)
                );
            }
            let text = inputs.get(&c.row).map_or(String::new(), |r| excerpt(r));
            let _ = write!(o, "\n```text\n{text}\n```\n");
        }
    }
    Ok(o)
}
