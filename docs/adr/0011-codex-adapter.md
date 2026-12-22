# 0011 Codex adapter

Status: Proposed.

## Context
Codex (0.179.0) has `PreToolUse` and `PermissionRequest` command hooks. Its `PreToolUse` cannot ask: `permissionDecision: ask` is invalid output, and Codex then runs the tool, as it does after any failed hook without `onFailure = "block"`. `PermissionRequest` fires only when Codex already wants an approval.

## Decision
- `callguard hook codex` answers both events. `PreToolUse`: allow says nothing, ask and deny deny. `PermissionRequest`: allow allows, ask says nothing (Codex asks the person), deny denies. Unattended (`--unattended`, or `approval_policy = "never"`), ask is deny in both.
- Every failure of the adapter is exit 2 with a reason, which blocks in both events without relying on `onFailure`. A call callguard could not evaluate (layer `fallback`) is a deny in both.
- Unenforced verdicts (shadow mode, judge off) say nothing, as in the other adapters. `judge-skipped-attended` is an ask: it relies on a prompt Codex does not have.
- `apply_patch` is one write call per file it adds, updates, deletes or moves to; the strictest decides. A patch that cannot be read is blocked.
- Only `Bash`, `apply_patch`, `view_image` and `mcp__*` get a tool kind. Another tool whose name callguard knows from a different harness is renamed `codex:<name>`, so it stays unknown.
- Patch paths are resolved as Codex does it, `..` by name. `PermissionRequest` does not say which directory a patch runs in, so a patch with a relative path is never allowed there.
- The project is the session's directory (the hook process's, or `workspace_cwd`), not a command's `workdir`, which the model chooses.

## Consequences
- An ask cannot be approved at the hook. In practice `PermissionRequest`'s "ask the person" is reached only by calls that get no `PreToolUse` event.
- A patch costs one evaluation (and possibly one judge call) per file, within 10 s; a larger one is blocked.
- The judge gets no transcript: Codex's rollout format is not read, so it cannot see what the user asked for.
- Enforcement holds only with the managed `requirements.toml` in the README, which pins the hooks on and unified exec off (`write_stdin` has no `PreToolUse` event).
