//! Kubernetes resources a session created, for the `kubectl delete` waiver.
//!
//! Evidence is only the session's own earlier calls: `kubectl create`, `run`,
//! `expose`, `apply -f` / `create -f` with a manifest the call carries (a
//! heredoc on `-f -`) or one the session wrote with the Write tool. A resource
//! is keyed by host (for `ssh host 'kubectl ...'`), kube context (`--context`,
//! `--kubeconfig`, `KUBECONFIG=`), namespace, normalised kind and name.
//!
//! Known limits: `apply` records what it names whether or not it existed (it
//! cannot tell create from update), `create` records a name that may have
//! failed with AlreadyExists, and a namespace set through `kubectl config` is
//! not seen (an absent `-n` means `default`).

use serde::{Deserialize, Serialize};

/// What a manifest document names; the namespace only when it has one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Item {
    pub kind: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ns: Option<String>,
}

/// A resource as the record keys it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Key {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ctx: String,
    /// Empty for a cluster-scoped kind.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ns: String,
    pub kind: String,
    pub name: String,
}

const CLUSTER_SCOPED: [&str; 12] = [
    "namespace",
    "node",
    "persistentvolume",
    "customresourcedefinition",
    "storageclass",
    "clusterrole",
    "clusterrolebinding",
    "priorityclass",
    "ingressclass",
    "apiservice",
    "mutatingwebhookconfiguration",
    "validatingwebhookconfiguration",
];

/// Kinds a waiver never covers: storage and cluster plumbing.
const NEVER: [&str; 6] = [
    "persistentvolumeclaim",
    "persistentvolume",
    "node",
    "customresourcedefinition",
    "volumesnapshot",
    "storageclass",
];

const PROTECTED_NS: [&str; 3] = ["kube-system", "kube-public", "kube-node-lease"];

/// The singular lower-case kind: `po`, `pods` and `Pod` are all `pod`.
pub fn kind_of(raw: &str) -> String {
    let k = raw.to_ascii_lowercase();
    // `deployments.apps`: the group does not change the kind.
    let k = k.split('.').next().unwrap_or_default();
    let known = match k {
        "po" | "pod" | "pods" => "pod",
        "deploy" | "deployment" | "deployments" => "deployment",
        "cm" | "configmap" | "configmaps" => "configmap",
        "ns" | "namespace" | "namespaces" => "namespace",
        "svc" | "service" | "services" => "service",
        "cj" | "cronjob" | "cronjobs" => "cronjob",
        "sts" | "statefulset" | "statefulsets" => "statefulset",
        "ds" | "daemonset" | "daemonsets" => "daemonset",
        "rs" | "replicaset" | "replicasets" => "replicaset",
        "ing" | "ingress" | "ingresses" => "ingress",
        "sa" | "serviceaccount" | "serviceaccounts" => "serviceaccount",
        "pvc" | "persistentvolumeclaim" | "persistentvolumeclaims" => "persistentvolumeclaim",
        "pv" | "persistentvolume" | "persistentvolumes" => "persistentvolume",
        "crd" | "crds" | "customresourcedefinition" | "customresourcedefinitions" => {
            "customresourcedefinition"
        }
        "no" | "node" | "nodes" => "node",
        "rc" | "replicationcontroller" | "replicationcontrollers" => "replicationcontroller",
        "hpa" | "horizontalpodautoscaler" | "horizontalpodautoscalers" => "horizontalpodautoscaler",
        "netpol" | "networkpolicy" | "networkpolicies" => "networkpolicy",
        "pdb" | "poddisruptionbudget" | "poddisruptionbudgets" => "poddisruptionbudget",
        "quota" | "resourcequota" | "resourcequotas" => "resourcequota",
        "sc" | "storageclass" | "storageclasses" => "storageclass",
        _ => "",
    };
    if !known.is_empty() {
        return known.to_owned();
    }
    if k.ends_with('s') && !k.ends_with("ss") {
        k[..k.len() - 1].to_owned()
    } else {
        k.to_owned()
    }
}

pub fn cluster_scoped(kind: &str) -> bool {
    CLUSTER_SCOPED.contains(&kind)
}

impl Key {
    /// `ns` None means the default namespace; a cluster-scoped kind has none.
    pub fn new(host: &str, ctx: &str, ns: Option<&str>, kind: &str, name: &str) -> Key {
        let kind = kind_of(kind);
        let ns = if cluster_scoped(&kind) {
            String::new()
        } else {
            ns.filter(|n| !n.is_empty()).unwrap_or("default").to_owned()
        };
        Key {
            host: host.to_owned(),
            ctx: ctx.to_owned(),
            ns,
            kind,
            name: name.to_owned(),
        }
    }

    /// Something a waiver must never cover, whoever made it.
    pub fn untouchable(&self) -> bool {
        NEVER.contains(&self.kind.as_str())
            || PROTECTED_NS.contains(&self.ns.as_str())
            || (self.kind == "namespace" && PROTECTED_NS.contains(&self.name.as_str()))
    }
}

/// One `kubectl` command line, as far as the waiver needs it.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Cmd {
    pub verb: String,
    /// Words after the verb that are not flags or flag values.
    pub pos: Vec<String>,
    pub ns: Option<String>,
    /// Sorted `name=value` pairs of the flags that select a cluster.
    pub ctx: String,
    pub files: Vec<String>,
    /// A selector, `--all` or `-A`: the targets are not named.
    pub broad: bool,
    pub dry_run: bool,
    pub name: Option<String>,
}

const VALUED: [&str; 24] = [
    "-n",
    "--namespace",
    "--context",
    "--kubeconfig",
    "--cluster",
    "--user",
    "-s",
    "--server",
    "--token",
    "--as",
    "--as-group",
    "--request-timeout",
    "-f",
    "--filename",
    "-l",
    "--selector",
    "--field-selector",
    "-o",
    "--output",
    "--grace-period",
    "--timeout",
    "--cascade",
    "--image",
    "--name",
];

/// Reads `args` (after the program name). The first positional word is the verb.
pub fn parse(args: &[&str]) -> Cmd {
    let mut c = Cmd::default();
    let mut ctx: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i];
        let (flag, inline) = match a.split_once('=') {
            Some((f, v)) if a.starts_with('-') => (f, Some(v)),
            _ => (a, None),
        };
        if !a.starts_with('-') || a == "-" {
            if c.verb.is_empty() {
                c.verb = a.to_owned();
            } else {
                c.pos.push(a.to_owned());
            }
            i += 1;
            continue;
        }
        if a == "--" {
            break;
        }
        let valued = VALUED.contains(&flag);
        let value = if !valued {
            None
        } else if let Some(v) = inline {
            Some(v)
        } else {
            i += 1;
            args.get(i).copied()
        };
        i += 1;
        let v = value.unwrap_or_default().to_owned();
        match flag {
            "-n" | "--namespace" => c.ns = Some(v),
            "--context" | "--kubeconfig" | "--cluster" | "--user" | "-s" | "--server" => {
                let name = flag.trim_start_matches('-');
                let name = if name == "s" { "server" } else { name };
                ctx.push(format!("{name}={v}"));
            }
            "-f" | "--filename" => c.files.push(v),
            "-l" | "--selector" | "--field-selector" | "--all" | "-A" | "--all-namespaces"
            | "-k" | "--kustomize" | "--raw" => c.broad = true,
            "--dry-run" => c.dry_run = inline.is_none_or(|v| v != "none"),
            "--name" => c.name = Some(v),
            _ => {}
        }
    }
    ctx.sort();
    c.ctx = ctx.join(";");
    c
}

/// What `kubectl create <kind> <name>` makes, from the words after `create`.
pub fn create_target(pos: &[String]) -> Option<(String, String)> {
    let first = pos.first()?;
    if let Some((k, n)) = first.split_once('/') {
        return (!n.is_empty()).then(|| (k.to_owned(), n.to_owned()));
    }
    let kind = kind_of(first);
    // `create secret generic NAME`, `create service clusterip NAME`.
    let name = match kind.as_str() {
        "secret" | "service" => pos.get(2)?,
        "token" => return None,
        _ => pos.get(1)?,
    };
    Some((kind, name.clone()))
}

/// The targets of `kubectl delete <kind> <names...>` or `<kind>/<name>...`;
/// None when a target is not one plain name (a list of kinds, `all`).
pub fn delete_targets(pos: &[String]) -> Option<Vec<(String, String)>> {
    let first = pos.first()?;
    let mut out = Vec::new();
    if first.contains('/') {
        for p in pos {
            let (k, n) = p.split_once('/')?;
            if n.is_empty() || n.contains('/') {
                return None;
            }
            out.push((k.to_owned(), n.to_owned()));
        }
    } else {
        if first.contains(',') || first == "all" || first == "*" || pos.len() < 2 {
            return None;
        }
        for n in &pos[1..] {
            out.push((first.clone(), n.clone()));
        }
    }
    out.iter()
        .all(|(k, n)| !k.is_empty() && !n.contains(['*', '$', '`']))
        .then_some(out)
}

// --- Manifests -------------------------------------------------------------------

/// The resources of a manifest (YAML documents or JSON); None if any document
/// cannot be read to a kind and a plain name, so nothing is half-recorded.
pub fn parse_manifest(text: &str) -> Option<Vec<Item>> {
    let t = text.trim_start();
    if t.starts_with('{') {
        let v: serde_json::Value = serde_json::from_str(t).ok()?;
        let docs = if v.get("kind").and_then(|k| k.as_str()) == Some("List") {
            v.get("items")?.as_array()?.clone()
        } else {
            vec![v]
        };
        return docs.iter().map(json_item).collect::<Option<Vec<_>>>();
    }
    let mut items = Vec::new();
    let mut doc: Vec<&str> = Vec::new();
    for line in text.lines().chain(std::iter::once("---")) {
        if line.trim_end() == "---" || line.starts_with("--- ") {
            if let Some(item) = yaml_doc(&doc)? {
                items.push(item);
            }
            doc.clear();
        } else {
            doc.push(line);
        }
    }
    (!items.is_empty()).then_some(items)
}

fn json_item(v: &serde_json::Value) -> Option<Item> {
    let kind = plain(v.get("kind")?.as_str()?)?;
    let meta = v.get("metadata")?;
    let name = plain(meta.get("name")?.as_str()?)?;
    let ns = match meta.get("namespace").and_then(|n| n.as_str()) {
        Some(n) => Some(plain(n)?),
        None => None,
    };
    (kind != "List").then_some(Item { kind, name, ns })
}

/// A value fit to key on: not empty, no shell or template syntax.
fn plain(v: &str) -> Option<String> {
    let v = v.trim();
    (!v.is_empty() && !v.contains(['$', '`', '{', '}', '|', '>', '*', '&', '!', '[', ']']))
        .then(|| v.to_owned())
}

fn scalar(v: &str) -> Option<String> {
    let v = match v.find(" #") {
        Some(i) => &v[..i],
        None => v,
    };
    plain(v.trim().trim_matches(['"', '\'']))
}

/// Ok(None) for a document with no content, None for one that cannot be read.
fn yaml_doc(lines: &[&str]) -> Option<Option<Item>> {
    let (mut kind, mut name, mut ns) = (None, None, None);
    let mut in_meta = false;
    let mut meta_indent: Option<usize> = None;
    let mut any = false;
    for l in lines {
        let body = l.trim_end();
        if body.trim().is_empty() || body.trim_start().starts_with('#') {
            continue;
        }
        any = true;
        let indent = body.len() - body.trim_start().len();
        let rest = body.trim_start();
        if indent == 0 {
            in_meta = false;
            if let Some(v) = rest.strip_prefix("kind:") {
                kind = Some(scalar(v)?);
            } else if rest.starts_with("metadata:") {
                in_meta = true;
                meta_indent = None;
            }
        } else if in_meta {
            let mi = *meta_indent.get_or_insert(indent);
            if indent == mi {
                if let Some(v) = rest.strip_prefix("name:") {
                    name = Some(scalar(v)?);
                } else if let Some(v) = rest.strip_prefix("namespace:") {
                    ns = Some(scalar(v)?);
                }
            }
        }
    }
    if !any {
        return Some(None);
    }
    let kind = kind?;
    (kind != "List").then_some(())?;
    Some(Some(Item {
        kind,
        name: name?,
        ns,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn kinds_normalise() {
        for (raw, want) in [
            ("po", "pod"),
            ("Pods", "pod"),
            ("deploy", "deployment"),
            ("deployments.apps", "deployment"),
            ("cm", "configmap"),
            ("ns", "namespace"),
            ("svc", "service"),
            ("Job", "job"),
            ("jobs", "job"),
            ("secrets", "secret"),
            ("ingresses", "ingress"),
        ] {
            assert_eq!(kind_of(raw), want, "{raw}");
        }
    }

    #[test]
    fn parse_reads_flags_and_cluster_selectors() {
        let c = parse(&[
            "--context=dev",
            "-n",
            "tools",
            "delete",
            "job",
            "a",
            "--grace-period",
            "0",
            "--force",
        ]);
        assert_eq!(c.verb, "delete");
        assert_eq!(c.pos, ["job", "a"]);
        assert_eq!(c.ns.as_deref(), Some("tools"));
        assert_eq!(c.ctx, "context=dev");
        assert!(!c.broad);
        let c = parse(&["delete", "pod", "-l", "app=x"]);
        assert!(c.broad);
        assert_eq!(c.pos, ["pod"]);
        assert!(parse(&["delete", "pod", "--all"]).broad);
        assert!(parse(&["delete", "pod", "-A"]).broad);
        let c = parse(&["--kubeconfig", "/tmp/k", "--context", "a", "get", "po"]);
        assert_eq!(c.ctx, "context=a;kubeconfig=/tmp/k");
        assert!(parse(&["create", "-f", "-", "--dry-run=client"]).dry_run);
        assert!(!parse(&["create", "-f", "-", "--dry-run=none"]).dry_run);
        assert_eq!(parse(&["apply", "-f", "-"]).files, ["-"]);
    }

    #[test]
    fn create_targets() {
        assert_eq!(
            create_target(&p(&["ns", "scratch"])),
            Some(("namespace".into(), "scratch".into()))
        );
        assert_eq!(
            create_target(&p(&["secret", "generic", "tok"])),
            Some(("secret".into(), "tok".into()))
        );
        assert_eq!(create_target(&p(&["token", "sa"])), None);
        assert_eq!(create_target(&p(&["job"])), None);
        assert_eq!(
            create_target(&p(&["job/a"])),
            Some(("job".into(), "a".into()))
        );
    }

    #[test]
    fn delete_targets_need_plain_names() {
        assert_eq!(
            delete_targets(&p(&["job", "a", "b"])),
            Some(vec![("job".into(), "a".into()), ("job".into(), "b".into())])
        );
        assert_eq!(
            delete_targets(&p(&["job/a", "pod/b"])),
            Some(vec![("job".into(), "a".into()), ("pod".into(), "b".into())])
        );
        assert_eq!(delete_targets(&p(&["job"])), None);
        assert_eq!(delete_targets(&p(&["pod,svc", "a"])), None);
        assert_eq!(delete_targets(&p(&["all", "a"])), None);
        assert_eq!(delete_targets(&p(&["job", "a*"])), None);
    }

    #[test]
    fn keys_scope_and_protect() {
        let a = Key::new("", "", None, "po", "x");
        assert_eq!(a, Key::new("", "", Some("default"), "pod", "x"));
        assert_ne!(a, Key::new("", "", Some("other"), "pod", "x"));
        assert_ne!(a, Key::new("h", "", None, "pod", "x"));
        assert_ne!(a, Key::new("", "context=prod", None, "pod", "x"));
        assert_eq!(Key::new("", "", Some("tools"), "ns", "s").ns, "");
        assert!(Key::new("", "", Some("kube-system"), "pod", "x").untouchable());
        assert!(Key::new("", "", None, "namespace", "kube-system").untouchable());
        assert!(Key::new("", "", None, "pvc", "x").untouchable());
        assert!(Key::new("", "", None, "crd", "x").untouchable());
        assert!(!Key::new("", "", None, "job", "x").untouchable());
    }

    #[test]
    fn manifests_with_several_documents() {
        let m = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: probe-cfg\n  namespace: tools\n  labels:\n    name: nope\ndata:\n  a: b\n---\n# note\napiVersion: batch/v1\nkind: Job\nmetadata:\n  name: \"batch-check\" # c\nspec:\n  template:\n    metadata:\n      name: inner\n";
        assert_eq!(
            parse_manifest(m),
            Some(vec![
                Item {
                    kind: "ConfigMap".into(),
                    name: "probe-cfg".into(),
                    ns: Some("tools".into())
                },
                Item {
                    kind: "Job".into(),
                    name: "batch-check".into(),
                    ns: None
                },
            ])
        );
        assert_eq!(
            parse_manifest("kind: Pod\nmetadata:\n  generateName: x-\n"),
            None
        );
        assert_eq!(
            parse_manifest("kind: Pod\nmetadata:\n  name: $NAME\n"),
            None
        );
        assert_eq!(parse_manifest("kind: List\nitems: []\n"), None);
        assert_eq!(parse_manifest(""), None);
        let j =
            r#"{"kind":"List","items":[{"kind":"Pod","metadata":{"name":"a","namespace":"n"}}]}"#;
        assert_eq!(
            parse_manifest(j),
            Some(vec![Item {
                kind: "Pod".into(),
                name: "a".into(),
                ns: Some("n".into())
            }])
        );
    }
}
