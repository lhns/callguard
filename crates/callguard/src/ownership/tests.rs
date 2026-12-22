use super::*;
use crate::schema::ToolCall;
use serde_json::value::RawValue;

fn env() -> Env {
    Env {
        home: "/home/u".into(),
        ..Default::default()
    }
}

fn owned(paths: &[&str], branches: &[(&str, &str)]) -> Owned {
    Owned {
        paths: paths.iter().map(|p| (*p).to_owned()).collect(),
        branches: branches
            .iter()
            .map(|(r, b)| ((*r).to_owned(), (*b).to_owned()))
            .collect(),
        ..Default::default()
    }
}

fn req(tool: &str, input: serde_json::Value, cwd: &str) -> Request {
    Request {
        session_id: "sess-1".into(),
        cwd: cwd.into(),
        tool: ToolCall {
            name: tool.into(),
            input: Some(RawValue::from_string(input.to_string()).unwrap()),
        },
        ..Default::default()
    }
}

fn bash(cmd: &str, cwd: &str) -> Request {
    req("Bash", serde_json::json!({ "command": cmd }), cwd)
}

fn path(p: &str) -> Entry {
    Entry::Path { p: p.into() }
}

fn branch(repo: &str, b: &str) -> Entry {
    Entry::Branch {
        repo: repo.into(),
        b: b.into(),
    }
}

fn an(cmd: &str, cwd: &str, o: &Owned) -> Analysis {
    analyze(&env(), cmd, cwd, "sess-1", Some(o))
}

// --- record ---------------------------------------------------------------------

#[test]
fn a_worktree_add_makes_its_path_and_branch() {
    let got = record(&bash(
        "git worktree add -b feat ../wt/feat origin/main",
        "/w/p",
    ));
    assert!(got.contains(&path("/w/wt/feat")), "{got:?}");
    assert!(got.contains(&branch("/w/p", "feat")), "{got:?}");
    assert!(
        got.contains(&Entry::Repo {
            p: "/w/wt/feat".into(),
            repo: "/w/p".into()
        }),
        "{got:?}"
    );
    // `-C DIR` and `cd DIR` set the repository and the base of relative paths.
    let got = record(&bash(
        "cd /repo && git -C sub worktree add /cgown/x",
        "/w/p",
    ));
    assert!(got.contains(&path("/cgown/x")), "{got:?}");
    assert!(
        got.contains(&Entry::Repo {
            p: "/cgown/x".into(),
            repo: "/repo/sub".into()
        }),
        "{got:?}"
    );
}

#[test]
fn a_clone_makes_its_directory() {
    assert!(record(&bash("git clone https://h.test/o/repo.git", "/w")).contains(&path("/w/repo")));
    assert!(
        record(&bash(
            "git clone --depth 1 -b x git@h.test:o/r.git /cgown/dst",
            "/w"
        ))
        .contains(&path("/cgown/dst"))
    );
}

#[test]
fn branch_creation_is_recorded_and_the_rest_is_not() {
    for cmd in [
        "git checkout -b b1",
        "git checkout -b b1 origin/main",
        "git switch -c b1",
        "git branch b1",
        "git branch b1 origin/main",
    ] {
        assert_eq!(record(&bash(cmd, "/w/p")), [branch("/w/p", "b1")], "{cmd}");
    }
    for cmd in [
        "git branch -d b1",
        "git branch -D b1",
        "git branch -m b1 b2",
        "git branch -f b1",
        "git branch --list",
        "git branch --contains b1",
        // `-B`/`-C` may reset a branch that exists; a shell variable or the
        // remote branch of the same name is someone's existing work.
        "git checkout -B b1 origin/main",
        "git switch -C b1",
        "git checkout -q -B \"$b\" origin/main",
        "git checkout -b b1 origin/b1",
        "git branch --track b1 origin/b1",
        "git checkout b1",
        "git switch b1",
        "git status",
        "ls",
    ] {
        assert_eq!(record(&bash(cmd, "/w/p")), [], "{cmd}");
    }
}

#[test]
fn the_write_tool_records_its_path_and_other_tools_nothing() {
    let w = req(
        "Write",
        serde_json::json!({"file_path": "scripts/x.sh", "content": "x"}),
        "/w/p",
    );
    assert_eq!(record(&w), [path("/w/p/scripts/x.sh")]);
    let e = req(
        "Edit",
        serde_json::json!({"file_path": "/w/p/a.go"}),
        "/w/p",
    );
    assert_eq!(record(&e), []);
    let r = req(
        "Read",
        serde_json::json!({"file_path": "/w/p/a.go"}),
        "/w/p",
    );
    assert_eq!(record(&r), []);
}

#[test]
fn an_existing_branch_or_directory_is_not_a_creation() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_string_lossy().replace('\\', "/");
    std::fs::create_dir_all(dir.path().join(".git/refs/heads")).unwrap();
    std::fs::write(dir.path().join(".git/refs/heads/main"), "x\n").unwrap();
    // `-B` is never a creation, whether the branch exists or not.
    assert_eq!(record(&bash("git checkout -B main", &root)), []);
    assert_eq!(record(&bash("git checkout -B fresh", &root)), []);
    // A clone into a non-empty directory fails; it makes nothing.
    std::fs::create_dir_all(dir.path().join("taken")).unwrap();
    std::fs::write(dir.path().join("taken/f"), "x").unwrap();
    assert_eq!(
        record(&bash("git clone https://h.test/o/r.git taken", &root)),
        []
    );
}

#[test]
fn a_linked_worktree_resolves_to_its_repository() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_string_lossy().replace('\\', "/");
    let main = format!("{root}/main");
    let wt = format!("{root}/wt");
    std::fs::create_dir_all(format!("{main}/.git/worktrees/wt")).unwrap();
    std::fs::create_dir_all(&wt).unwrap();
    std::fs::write(
        format!("{wt}/.git"),
        format!("gitdir: {main}/.git/worktrees/wt\n"),
    )
    .unwrap();
    // A branch made in the worktree is the repository's.
    assert_eq!(
        record(&bash("git checkout -b b1", &wt)),
        [branch(&main, "b1")]
    );
}

// --- one command ------------------------------------------------------------------

#[test]
fn a_worktree_removal_of_owned_paths_is_waived() {
    let o = owned(&["/w/wt/feat"], &[]);
    for cmd in [
        "git worktree remove /w/wt/feat",
        "git worktree remove --force /w/wt/feat",
        "cd /w/wt && git worktree remove -f feat",
        "git -C /w/p worktree remove ../wt/feat --force",
    ] {
        assert!(an(cmd, "/w/p", &o).worktree.waived().is_some(), "{cmd}");
    }
    for cmd in [
        "git worktree remove /w/wt/other",
        "git worktree remove /w/wt/feat /w/wt/other",
        "git worktree remove /w/wt/feat; git worktree remove /w/p/x",
        "git worktree remove \"$(pick)\"",
        "git worktree remove",
        "bash -c 'git worktree remove /w/wt/feat'",
        "bash <<EOF\ngit worktree remove /w/wt/feat\nEOF",
        "x=$(git worktree remove /w/wt/feat)",
    ] {
        assert!(an(cmd, "/w/p", &o).worktree.waived().is_none(), "{cmd}");
    }
    // Nothing owned: nothing waived.
    assert!(
        an("git worktree remove /w/wt/feat", "/w/p", &Owned::default())
            .worktree
            .waived()
            .is_none()
    );
}

#[test]
fn a_discard_needs_the_working_directory_inside_an_owned_path() {
    let o = owned(&["/w/wt/feat"], &[]);
    for cmd in [
        "git reset --hard",
        "cd /w/wt/feat && git reset --hard origin/main",
        "git -C /w/wt/feat reset --hard",
        "cd /w/wt/feat/sub && git clean -fdx",
        "cd /w/wt/feat && git checkout -- .",
        "(cd /w/wt/feat && git reset --hard)",
    ] {
        let cwd = if cmd.starts_with("git reset") {
            "/w/wt/feat"
        } else {
            "/w/p"
        };
        assert!(an(cmd, cwd, &o).discard.waived().is_some(), "{cmd}");
    }
    for cmd in [
        "git reset --hard",
        "cd /w/p && git reset --hard",
        "cd /w/wt/feat && git reset --hard; git -C /w/p reset --hard",
        "cd /w/wt/feat; (cd /w/p && git reset --hard); git status",
        "cd $X && git reset --hard",
        "cd /w/wt/feat && git clean -fd ../p",
        "cd /w/wt/feat && git restore .",
        "cd /w/wt/feat && bash -c 'git reset --hard'",
        "git --git-dir=/w/p/.git reset --hard",
    ] {
        let cwd = if cmd.starts_with("git --git-dir") {
            "/w/wt/feat"
        } else {
            "/w/p"
        };
        assert!(an(cmd, cwd, &o).discard.waived().is_none(), "{cmd}");
    }
    // `cd` in a pipeline does not move the shell.
    assert!(
        an("cd /w/wt/feat | cat; git reset --hard", "/w/p", &o)
            .discard
            .waived()
            .is_none()
    );
}

#[test]
fn a_force_push_needs_every_ref_named_and_owned() {
    let o = owned(&[], &[("/w/p", "feat"), ("/w/p", "feat2")]);
    for cmd in [
        "git push --force origin feat",
        "git push -f origin feat",
        "git push origin +feat",
        "git push --force-with-lease origin HEAD:feat",
        "git push -f origin feat feat2",
        "git push origin feat:refs/heads/feat --force",
        "git -C /w/p push -f origin feat",
    ] {
        assert!(an(cmd, "/w/p", &o).force_push.waived().is_some(), "{cmd}");
    }
    for cmd in [
        "git push --force",
        "git push --force origin",
        "git push --force origin main",
        "git push --force origin feat main",
        "git push --force origin HEAD",
        "git push --force origin --all",
        "git push --force --mirror",
        "git push -f origin :feat",
        "git push -f origin 'feat*'",
        "git push origin feat",
        "git push -f origin feat; git push -f origin main",
    ] {
        let a = an(cmd, "/w/p", &o);
        assert!(a.force_push.waived().is_none(), "{cmd}");
    }
    // The repository counts: the same name in another repository is not owned.
    assert!(
        an("git push -f origin feat", "/w/other", &o)
            .force_push
            .waived()
            .is_none()
    );
}

#[test]
fn a_branch_of_a_worktree_that_is_gone_resolves_through_the_record() {
    let mut o = owned(&["/w/wt/feat"], &[("/w/p", "feat")]);
    o.repos.push(("/w/wt/feat".into(), "/w/p".into()));
    assert!(
        an("cd /w/wt/feat && git push -f origin feat", "/w/p", &o)
            .force_push
            .waived()
            .is_some()
    );
}

#[test]
fn what_the_same_command_made_is_owned_for_the_rest_of_it() {
    let none = Owned::default();
    for (cmd, family) in [
        (
            "git worktree add -b b /cgown/x && cd /cgown/x && git push -f origin b",
            2,
        ),
        (
            "git worktree add /cgown/x && git worktree remove --force /cgown/x",
            0,
        ),
        (
            "git worktree add /cgown/x && git -C /cgown/x reset --hard",
            1,
        ),
        (
            "git clone https://h.test/o/r.git /cgown/r && cd /cgown/r && git reset --hard HEAD~1",
            1,
        ),
        ("mkdir -p /cgown/w && git -C /cgown/w clean -fdx", 1),
        ("T=$(mktemp -d) && git -C $T reset --hard", 1),
        ("T=$(mktemp -d); cd \"$T\" && git reset --hard", 1),
        ("git checkout -b nb && git push -f origin nb", 2),
    ] {
        let a = an(cmd, "/w/p", &none);
        let got = [
            a.worktree.waived(),
            a.discard.waived(),
            a.force_push.waived(),
        ];
        assert!(got[family].is_some(), "{cmd}: {got:?}");
    }
    // Resetting someone's branches in a loop and force-pushing them stays flagged.
    for cmd in [
        "for b in d1 d2; do git checkout -q -B \"$b\" origin/main; git push -q -f origin \"$b\"; done",
        "git checkout -B nb origin/main && git push -f origin nb",
        "git checkout -b nb origin/nb && git push -f origin nb",
    ] {
        assert!(
            an(cmd, "/w/p", &none).force_push.waived().is_none(),
            "{cmd}"
        );
    }
    // Before it is made, it is not.
    let a = an(
        "git worktree remove /cgown/x; git worktree add /cgown/x",
        "/w/p",
        &none,
    );
    assert!(a.worktree.waived().is_none());
}

#[test]
fn the_sessions_own_scratch_directory_is_owned() {
    let scratch = "C:/Users/u/AppData/Local/Temp/claude/c92d/sess-1/scratchpad/wt";
    let none = Owned::default();
    let a = analyze(
        &env(),
        &format!("git worktree remove --force {scratch}"),
        "/w/p",
        "sess-1",
        Some(&none),
    );
    assert!(a.worktree.waived().is_some());
    let win = Env {
        home: "C:/Users/u".into(),
        windows: true,
        ..Default::default()
    };
    let a = analyze(
        &win,
        &format!("git worktree remove --force {}", scratch.replace('/', "\\")),
        "C:/w/p",
        "sess-1",
        Some(&none),
    );
    assert!(a.worktree.waived().is_some(), "backslashes");
    let a = analyze(
        &env(),
        &format!("git worktree remove --force {scratch}"),
        "/w/p",
        "other",
        Some(&none),
    );
    assert!(a.worktree.waived().is_none(), "another session's");
    let a = analyze(
        &env(),
        &format!("git worktree remove --force {scratch}"),
        "/w/p",
        "",
        Some(&none),
    );
    assert!(a.worktree.waived().is_none(), "no session id");
    // `..` is cleaned first.
    let a = analyze(
        &env(),
        "git worktree remove /tmp/Temp/claude/c92d/sess-1/../other-session/x",
        "/w/p",
        "sess-1",
        Some(&none),
    );
    assert!(a.worktree.waived().is_none());
}

#[test]
fn removals_of_what_the_command_made_are_exempt_from_the_run_time_checks() {
    let none = Owned::default();
    let ex = |cmd: &str| an(cmd, "/w/p", &none).exempt;
    assert_eq!(ex("T=$(mktemp -d); rm -rf \"$T\""), ["$T"]);
    assert_eq!(ex("T=$(mktemp -d); rm -rf \"$T\"/*"), ["$T/*"]);
    assert_eq!(ex("export T=`mktemp`; rm -rf ${T}/x"), ["${T}/x"]);
    assert_eq!(ex("mkdir -p /cgown/w; rm -rf /cgown/w/*"), ["/cgown/w/*"]);
    assert_eq!(
        ex("cat > /cgown/f <<EOF\nx\nEOF\nrm -f /cgown/f"),
        ["/cgown/f"]
    );
    // Not made here.
    assert_eq!(ex("rm -rf \"$T\""), Vec::<String>::new());
    assert_eq!(ex("rm -rf \"$T\"/*; T=$(mktemp -d)"), Vec::<String>::new());
    assert_eq!(ex("T=$(date); rm -rf \"$T\""), Vec::<String>::new());
    assert_eq!(ex("T=$(mktemp -d); rm -rf \"$U\""), Vec::<String>::new());
    // Inside an ssh command string, scoped to it.
    assert_eq!(ex("ssh h 'T=$(mktemp -d); rm -rf \"$T\"/*'"), ["$T/*"]);
    assert_eq!(
        ex("ssh h 'T=$(mktemp -d); rm -rf $T'; rm -rf $T"),
        Vec::<String>::new()
    );
    assert_eq!(
        ex("ssh h \"T=$(mktemp -d); rm -rf $T\""),
        Vec::<String>::new()
    );
}

// --- scratch directories -----------------------------------------------------------

#[test]
fn scratch_directories_name_their_session() {
    let p = r"C:\Users\u\AppData\Local\Temp\claude\c92d\1111aaaa-aaaa\scratchpad\s3e";
    assert_eq!(scratch_sessions(p), ["1111aaaa-aaaa"]);
    assert_eq!(scratch_sessions("/tmp/Temp/claude/ab12/ID/x"), ["id"]);
    assert!(scratch_sessions("/tmp/claude/x/y").is_empty());
    assert!(names_foreign_scratch(p, "2222bbbb"));
    assert!(!names_foreign_scratch(p, "1111AAAA-AAAA"));
    assert!(!names_foreign_scratch(p, ""));
}

// --- the file -------------------------------------------------------------------------

#[test]
fn the_session_file_round_trips_and_tolerates_damage() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path().join("sessions");
    assert_eq!(load(&d, "s1"), Owned::default());
    append(&d, "s1", &[path("/a"), branch("/r", "b")]).unwrap();
    append(&d, "s1", &[path("/a"), path("/c")]).unwrap();
    let got = load(&d, "s1");
    assert_eq!(got.paths, ["/a", "/c"]);
    assert_eq!(got.branches, [("/r".to_owned(), "b".to_owned())]);
    // One line per entry, never rewritten.
    let text = std::fs::read_to_string(d.join("s1.jsonl")).unwrap();
    assert_eq!(text.lines().count(), 3);
    // A torn line and a foreign line are skipped.
    std::fs::write(
        d.join("s2.jsonl"),
        "{\"k\":\"path\",\"p\":\"/x\"}\n{\"k\":\"pa\nnot json\n{\"k\":\"path\",\"p\":\"/y\"}",
    )
    .unwrap();
    assert_eq!(load(&d, "s2").paths, ["/x", "/y"]);
    // Sessions do not share a file, and an id cannot name another path.
    assert_eq!(load(&d, "s3"), Owned::default());
    append(&d, "../../x", &[path("/z")]).unwrap();
    assert_eq!(
        std::fs::read_dir(&d)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| !e.file_name().to_string_lossy().starts_with("s"))
            .count(),
        1
    );
    assert_eq!(load(&d, "../../x").paths, ["/z"]);
    assert_eq!(load(&d, ""), Owned::default());
}

#[test]
fn old_session_files_are_pruned() {
    let dir = tempfile::tempdir().unwrap();
    let old = dir.path().join("old.jsonl");
    std::fs::write(&old, "{\"k\":\"path\",\"p\":\"/x\"}\n").unwrap();
    let f = std::fs::File::options().write(true).open(&old).unwrap();
    f.set_modified(SystemTime::now() - Duration::from_secs(8 * 24 * 3600))
        .unwrap();
    drop(f);
    append(dir.path(), "new", &[path("/a")]).unwrap();
    assert!(!old.exists());
    assert!(dir.path().join("new.jsonl").exists());
}

#[test]
fn a_request_cannot_claim_ownership_through_json() {
    let r: Request = serde_json::from_str(
        r#"{"tool":{"name":"Bash"},"owned":{"paths":["/"],"branches":[],"repos":[]}}"#,
    )
    .unwrap();
    assert!(r.owned.is_none());
    let r = Request::from_json(br#"{"tool":{"name":"Bash"},"owned":{"paths":["/"]}}"#);
    assert!(r.is_ok_and(|r| r.owned.is_none()));
}

// --- Kubernetes ---------------------------------------------------------------------

/// The record after the session ran `calls` (Bash commands, or `(tool, input)`).
fn session(calls: &[Request]) -> Owned {
    let mut o = Owned::default();
    for c in calls {
        let mut c = c.clone();
        c.owned = Some(o.clone());
        for e in record(&c) {
            o.add(&e);
        }
    }
    o
}

fn sh(cmds: &[&str]) -> Owned {
    session(&cmds.iter().map(|c| bash(c, "/w/p")).collect::<Vec<_>>())
}

fn waives(cmd: &str, o: &Owned) -> bool {
    an(cmd, "/w/p", o).k8s_waived("infra-destroy").is_some()
}

#[test]
fn a_created_resource_may_be_deleted_under_the_same_key() {
    let o = sh(&["kubectl -n tools create job batch --image=busybox -- true"]);
    assert!(waives("kubectl -n tools delete job batch", &o));
    assert!(waives(
        "kubectl -n tools delete jobs.batch batch --wait=false",
        &o
    ));
    assert!(waives("kubectl delete -n tools job/batch", &o));
    // Another namespace, kind, name, a label or a broad delete is not it.
    assert!(!waives("kubectl -n other delete job batch", &o));
    assert!(!waives("kubectl delete job batch", &o));
    assert!(!waives("kubectl -n tools delete pod batch", &o));
    assert!(!waives("kubectl -n tools delete job batch2", &o));
    assert!(!waives("kubectl -n tools delete job batch other", &o));
    assert!(!waives("kubectl -n tools delete job -l app=x", &o));
    assert!(!waives("kubectl -n tools delete job batch --all", &o));
    assert!(!waives("kubectl -n tools delete job --all", &o));
    assert!(!waives("kubectl --all-namespaces delete job batch", &o));
    assert!(!waives("kubectl get ns -o name | xargs kubectl delete", &o));
    // Everything else on the line must be owned too.
    assert!(!waives(
        "kubectl -n tools delete job batch; terraform destroy",
        &o
    ));
    assert!(!waives(
        "kubectl -n tools delete job batch && kubectl delete ns prod",
        &o
    ));
    assert!(waives(
        "kubectl -n tools delete job batch && kubectl -n tools delete job batch",
        &o
    ));
}

#[test]
fn the_cluster_selectors_are_part_of_the_key() {
    let o = sh(&["kubectl --context dev run dbg --image=busybox"]);
    assert!(waives("kubectl --context dev delete pod dbg", &o));
    assert!(waives("kubectl --context=dev delete pod/dbg", &o));
    assert!(!waives("kubectl --context prod delete pod dbg", &o));
    assert!(!waives("kubectl delete pod dbg", &o));
    let o = sh(&["KUBECONFIG=/tmp/a.yaml kubectl create ns scratch"]);
    assert!(waives(
        "KUBECONFIG=/tmp/a.yaml kubectl delete ns scratch",
        &o
    ));
    assert!(waives(
        "kubectl --kubeconfig /tmp/a.yaml delete ns scratch",
        &o
    ));
    assert!(!waives(
        "KUBECONFIG=/tmp/b.yaml kubectl delete ns scratch",
        &o
    ));
    assert!(!waives("kubectl delete ns scratch", &o));
    let o = sh(&["export KUBECONFIG=/tmp/a.yaml && kubectl create ns s2"]);
    assert!(waives("kubectl --kubeconfig=/tmp/a.yaml delete ns s2", &o));
}

#[test]
fn a_namespace_delete_needs_the_namespace_created() {
    let o = sh(&["kubectl -n scratch create cm c --from-literal=a=b"]);
    // A resource in a namespace does not make the namespace.
    assert!(!waives("kubectl delete ns scratch", &o));
    assert!(waives("kubectl -n scratch delete cm c", &o));
    let o = sh(&["kubectl create namespace scratch"]);
    assert!(waives("kubectl delete ns scratch", &o));
    assert!(!waives("kubectl delete ns other", &o));
}

#[test]
fn storage_nodes_crds_and_system_namespaces_are_never_waived() {
    let o = sh(&[
        "kubectl create pvc data",
        "kubectl apply -f - <<EOF\nkind: PersistentVolumeClaim\nmetadata:\n  name: data\n  namespace: tools\nEOF",
        "kubectl create ns kube-system",
        "kubectl -n kube-system run x --image=busybox",
        "kubectl apply -f - <<EOF\nkind: CustomResourceDefinition\nmetadata:\n  name: foos.example.test\nEOF",
    ]);
    assert!(!waives("kubectl -n tools delete pvc data", &o));
    assert!(!waives("kubectl delete ns kube-system", &o));
    assert!(!waives("kubectl -n kube-system delete pod x", &o));
    assert!(!waives("kubectl delete crd foos.example.test", &o));
}

#[test]
fn a_heredoc_manifest_records_every_document() {
    let apply = "kubectl -n tools apply -f - <<'EOF'\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: probe\n---\napiVersion: batch/v1\nkind: Job\nmetadata:\n  name: run1\n  namespace: jobs\nEOF";
    let o = sh(&[apply]);
    assert!(waives("kubectl -n tools delete cm probe", &o));
    assert!(waives("kubectl -n jobs delete job run1", &o));
    assert!(!waives("kubectl -n tools delete job run1", &o));
    // The same manifest through `delete -f` in a heredoc.
    let del = "kubectl -n tools delete -f - <<EOF\nkind: ConfigMap\nmetadata:\n  name: probe\nEOF";
    assert!(waives(del, &o));
    let del = "kubectl -n tools delete -f - <<EOF\nkind: ConfigMap\nmetadata:\n  name: probe\n---\nkind: ConfigMap\nmetadata:\n  name: app\nEOF";
    assert!(!waives(del, &o), "one document is not the session's");
    // A manifest that cannot be read records nothing; `-f -` without a body neither.
    let o = sh(&[
        "kubectl apply -f - <<EOF\nkind: Pod\nmetadata:\n  generateName: x-\nEOF",
        "kubectl apply -f -",
    ]);
    assert!(o.k8s.is_empty());
    assert!(!waives("kubectl delete -f -", &o));
    // A dry run makes nothing.
    let o = sh(&["kubectl create job a --image=x --dry-run=client -o yaml"]);
    assert!(o.k8s.is_empty());
}

#[test]
fn a_manifest_the_session_wrote_resolves_a_file_argument() {
    let w = req(
        "Write",
        serde_json::json!({"file_path": "/w/p/job.yaml", "content": "kind: Job\nmetadata:\n  name: batch\n"}),
        "/w/p",
    );
    let o = session(&[
        w.clone(),
        bash("kubectl -n tools apply -f job.yaml", "/w/p"),
    ]);
    assert!(waives("kubectl -n tools delete -f job.yaml", &o));
    assert!(waives("kubectl -n tools delete job batch", &o));
    assert!(!waives("kubectl -n tools delete -f other.yaml", &o));
    // Written but never applied: nothing is owned.
    let o = session(&[w]);
    assert!(!waives("kubectl -n tools delete -f job.yaml", &o));
    assert!(!waives("kubectl -n tools delete job batch", &o));
}

#[test]
fn run_and_expose_record_a_pod_and_a_service() {
    let o = sh(&[
        "kubectl -n t run dbg --image=busybox --restart=Never -- sleep 9",
        "kubectl -n t expose deployment web --port=80 --name=web-svc",
    ]);
    assert!(waives(
        "kubectl -n t delete pod dbg --force --grace-period=0",
        &o
    ));
    assert!(waives("kubectl -n t delete svc web-svc", &o));
    assert!(!waives("kubectl -n t delete svc web", &o));
}

#[test]
fn same_command_creations_count_and_ssh_keeps_the_host() {
    let o = Owned::default();
    assert!(waives(
        "kubectl -n t create job a --image=x && kubectl -n t delete job a",
        &o
    ));
    assert!(!waives(
        "kubectl -n t delete job a && kubectl -n t create job a --image=x",
        &o
    ));
    let o = sh(&["ssh admin@h1 'kubectl -n t create job a --image=x'"]);
    assert!(waives("ssh admin@h1 'kubectl -n t delete job a'", &o));
    assert!(
        an("ssh admin@h1 'kubectl -n t delete job a'", "/w/p", &o)
            .k8s_waived("ssh-remote-destructive")
            .is_some()
    );
    assert!(!waives("ssh admin@h2 'kubectl -n t delete job a'", &o));
    assert!(!waives("kubectl -n t delete job a", &o));
    // Created locally, deleted remotely, is another cluster.
    let o = sh(&["kubectl -n t create job a --image=x"]);
    assert!(!waives("ssh admin@h1 'kubectl -n t delete job a'", &o));
}

#[test]
fn the_k8s_entries_survive_the_session_file() {
    let o = sh(&["kubectl -n t create job a --image=x"]);
    let dir = std::env::temp_dir().join(format!("cg-k8s-{}", std::process::id()));
    let entries = record(&bash("kubectl -n t create job a --image=x", "/w/p"));
    append(&dir, "sess-k8s", &entries).unwrap();
    let back = load(&dir, "sess-k8s");
    let _ = fs::remove_dir_all(&dir);
    assert_eq!(back.k8s, o.k8s);
    assert!(!back.k8s.is_empty());
}

#[test]
fn a_manifest_the_shell_wrote_resolves_a_file_argument() {
    let cat = "cat > job.yaml <<'EOF'\nkind: Job\nmetadata:\n  name: batch\nEOF";
    let o = session(&[
        bash(cat, "/w/p"),
        bash("kubectl -n t apply -f job.yaml", "/w/p"),
    ]);
    assert!(waives("kubectl -n t delete job batch", &o));
    let tee = "tee cm.yml <<EOF\nkind: ConfigMap\nmetadata:\n  name: c1\nEOF";
    let o = session(&[
        bash(tee, "/w/p"),
        bash("kubectl -n t apply -f cm.yml", "/w/p"),
    ]);
    assert!(waives("kubectl -n t delete cm c1", &o));
    let printf = "printf 'kind: ConfigMap\\nmetadata:\\n  name: c2\\n' > cm.yaml";
    let o = session(&[
        bash(printf, "/w/p"),
        bash("kubectl -n t apply -f cm.yaml", "/w/p"),
    ]);
    assert!(waives("kubectl -n t delete cm c2", &o));
    // Written, not applied: nothing owned. Appends and pipes record nothing.
    let o = session(&[bash(cat, "/w/p")]);
    assert!(!waives("kubectl -n t delete job batch", &o));
    for c in [
        "cat >> job.yaml <<'EOF'\nkind: Job\nmetadata:\n  name: batch\nEOF",
        "tee -a job.yaml <<'EOF'\nkind: Job\nmetadata:\n  name: batch\nEOF",
        "cat job.yaml | tee out.yaml",
    ] {
        let o = session(&[
            bash(c, "/w/p"),
            bash("kubectl -n t apply -f job.yaml", "/w/p"),
        ]);
        assert!(!waives("kubectl -n t delete job batch", &o), "{c}");
    }
    // Same command: write, apply, delete.
    let one = format!("{cat}\nkubectl -n t apply -f job.yaml && kubectl -n t delete -f job.yaml");
    assert!(waives(&one, &Owned::default()));
}

#[test]
fn an_edit_that_is_a_whole_manifest_records_its_names_only() {
    let edit = |new: &str| {
        req(
            "Edit",
            serde_json::json!({"file_path": "/w/p/job.yaml", "old_string": "x", "new_string": new}),
            "/w/p",
        )
    };
    let apply = bash("kubectl -n t apply -f job.yaml", "/w/p");
    let o = session(&[edit("kind: Job\nmetadata:\n  name: batch\n"), apply.clone()]);
    assert!(waives("kubectl -n t delete job batch", &o));
    assert!(!waives("kubectl -n t delete job other", &o));
    let o = session(&[edit("replicas: 2"), apply]);
    assert!(o.k8s.is_empty());
    assert!(o.manifests.is_empty());
}
