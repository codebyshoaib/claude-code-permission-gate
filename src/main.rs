//! claude-gate: one binary for Claude Code's hooks. Every error inside the binary exits 2, which Claude
//! Code treats as "block", so a broken gate blocks instead of waving calls through.
//!
//!   approve   PreToolUse   push / PR / merge / send / deploy / gate-config edits -> ask; credential reads -> block
//!   diff-cap  PreToolUse   uncommitted diff over the cap -> block
//!   lint      PostToolUse  the repo's lint command fails on the edited file -> block
//!   test      Stop         the repo's test command fails while the tree is dirty -> block
//!   archive   SessionEnd   copy the transcript out of Claude Code's config dir
//!
//! The approve policy lives in ~/.config/claude-gate/policy.json (see policy.default.json).
//! Per-repo commands live in `<repo>/.claude-gate.json`:
//! {"lint": "cmd {file}", "test": "cmd", "diff_cap": 400, "locked": ["**/tests/acceptance/**"]}.

mod policy;
mod shell;

use policy::Policy;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

const DEFAULT_DIFF_CAP: u64 = 400;
const REPO_CONFIG: &str = ".claude-gate.json";
const LOCKFILES: &[&str] = &[
    "Cargo.lock",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "poetry.lock",
    "uv.lock",
    "bun.lockb",
];
const EDIT_TOOLS: &[&str] = &["Edit", "Write", "MultiEdit", "NotebookEdit"];

enum Verdict {
    Allow,
    Ask(String),
    Block(String),
}

fn main() -> ExitCode {
    let mode = std::env::args().nth(1).unwrap_or_default();
    let mut raw = String::new();
    let result = std::io::stdin()
        .read_to_string(&mut raw)
        .map_err(|e| format!("cannot read hook input: {e}"))
        .and_then(|_| {
            serde_json::from_str::<Value>(&raw).map_err(|e| format!("bad hook input: {e}"))
        })
        .and_then(|input| match mode.as_str() {
            "approve" => Policy::load().and_then(|p| approve(&input, &p)),
            "diff-cap" => diff_cap(&input),
            "lint" => lint(&input),
            "test" => test(&input),
            "archive" => archive(&input),
            _ => Err(format!("unknown mode '{mode}'")),
        });
    match result {
        Ok(Verdict::Allow) => ExitCode::SUCCESS,
        Ok(Verdict::Ask(reason)) => {
            let out = json!({"hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "ask",
                "permissionDecisionReason": format!("claude-gate: {reason} needs your approval."),
            }});
            println!("{out}");
            ExitCode::SUCCESS
        }
        Ok(Verdict::Block(reason)) => {
            eprintln!("{reason}");
            ExitCode::from(2)
        }
        Err(e) => {
            eprintln!("claude-gate failed, so the call is blocked: {e}");
            ExitCode::from(2)
        }
    }
}

fn str_field<'a>(v: &'a Value, key: &str) -> Result<&'a str, String> {
    v[key]
        .as_str()
        .ok_or_else(|| format!("hook input has no '{key}'"))
}

fn approve(input: &Value, policy: &Policy) -> Result<Verdict, String> {
    let tool = str_field(input, "tool_name")?;
    let ti = &input["tool_input"];
    if tool == "Bash" {
        let cmd = str_field(ti, "command")?;
        let lower = cmd.to_lowercase();
        if let Some(rule) = policy.bash_block.iter().find(|r| r.matches(&lower)) {
            return Ok(Verdict::Block(format!("claude-gate: {}", rule.reason)));
        }
        if shell::loads_dotenv(cmd) {
            return Ok(Verdict::Block(
                "claude-gate: loading .env into a shell echoes its lines on any error; let the app read it.".into(),
            ));
        }
        // An ask here is easy to approve without reading the command, so these are refused outright.
        if let Some(d) = policy
            .credential_dirs
            .iter()
            .find(|d| cmd.contains(d.as_str()))
        {
            return Ok(Verdict::Block(format!(
                "claude-gate: shell commands do not read credential files ({d}); use the tool that owns them."
            )));
        }
        if let Some(rule) = policy.bash_ask.iter().find(|r| r.matches(&lower)) {
            return Ok(Verdict::Ask(rule.reason.clone()));
        }
        if let Some(why) = shell::needs_approval(cmd, &policy.message_hosts) {
            return Ok(Verdict::Ask(why));
        }
        for w in shell::write_candidates(cmd) {
            let path = absolute(input, &w)?;
            if path.is_file() && is_locked(&path)? {
                return Ok(Verdict::Ask(format!(
                    "a command that may change a locked acceptance test ({w})"
                )));
            }
        }
        return Ok(Verdict::Allow);
    }
    if let Some(name) = tool.strip_prefix("mcp__") {
        let (server, op) = name.split_once("__").unwrap_or(("", name));
        let op = op.to_lowercase();
        // A listed server: its allow list runs, its block list is refused, anything else (new tools too) asks.
        if let Some(s) = policy.mcp_servers.get(server) {
            return Ok(if s.block.contains(&op) {
                Verdict::Block(format!("claude-gate: {tool} is blocked by policy."))
            } else if s.allow.contains(&op) {
                Verdict::Allow
            } else {
                Verdict::Ask(tool.to_string())
            });
        }
        if policy.mcp_ask_words.iter().any(|w| op.contains(w.as_str())) {
            return Ok(Verdict::Ask(tool.to_string()));
        }
        return Ok(Verdict::Allow);
    }
    let path = match tool {
        "Read" | "Grep" | "Glob" => ti["file_path"]
            .as_str()
            .or_else(|| ti["path"].as_str())
            .map(|p| absolute(input, p))
            .transpose()?,
        _ if EDIT_TOOLS.contains(&tool) => Some(edit_path(input)?),
        _ => None,
    };
    let Some(path) = path else {
        return Ok(Verdict::Allow);
    };
    let text = path.to_string_lossy();
    if shell::is_secret_path(&text) {
        return Ok(Verdict::Ask(format!(
            "{tool} on a credentials file ({})",
            path.display()
        )));
    }
    if EDIT_TOOLS.contains(&tool) {
        if shell::is_gate_config(&text) {
            return Ok(Verdict::Ask(format!(
                "changing gate or hook config ({})",
                path.display()
            )));
        }
        if is_machine_path(&path) {
            return Ok(Verdict::Ask(format!(
                "changing a machine file ({})",
                path.display()
            )));
        }
        // Writing a new acceptance test is free; changing one that exists needs a human.
        if path.is_file() && is_locked(&path)? {
            return Ok(Verdict::Ask(format!(
                "changing a locked acceptance test ({})",
                path.display()
            )));
        }
    }
    Ok(Verdict::Allow)
}

/// System files and the dotfiles that change how this machine or its agents behave.
fn is_machine_path(path: &Path) -> bool {
    if ["/etc", "/usr", "/boot", "/lib", "/bin", "/sbin", "/var/lib"]
        .iter()
        .any(|d| path.starts_with(d))
    {
        return true;
    }
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        return false;
    };
    let Ok(rel) = path.strip_prefix(&home) else {
        return false;
    };
    [
        ".bashrc",
        ".zshrc",
        ".profile",
        ".bash_profile",
        ".zprofile",
        ".gitconfig",
        ".ssh",
        ".claude",
        ".config/systemd",
        ".config/autostart",
        ".local/bin",
        ".cargo/bin",
        ".local/share/applications",
    ]
    .iter()
    .any(|d| rel.starts_with(d))
}

fn absolute(input: &Value, p: &str) -> Result<PathBuf, String> {
    let p = PathBuf::from(p);
    Ok(if p.is_absolute() {
        p
    } else {
        PathBuf::from(str_field(input, "cwd")?).join(p)
    })
}

fn diff_cap(input: &Value) -> Result<Verdict, String> {
    let tool = str_field(input, "tool_name")?;
    let path = edit_path(input)?;
    let Some(root) = git_root(&path)? else {
        return Ok(Verdict::Allow);
    };
    let cap = config(&root)?["diff_cap"]
        .as_u64()
        .unwrap_or(DEFAULT_DIFF_CAP);
    let current = changed_lines(&root)?;
    let adding = edit_lines(tool, &input["tool_input"], &path);
    let total = current + adding;
    if total > cap {
        return Ok(Verdict::Block(format!(
            "claude-gate: this edit would bring the uncommitted diff in {} to about {total} lines (cap {cap}). \
             Commit or split the work first. Raising diff_cap in {REPO_CONFIG} needs the user's OK.",
            root.display()
        )));
    }
    Ok(Verdict::Allow)
}

fn lint(input: &Value) -> Result<Verdict, String> {
    let path = edit_path(input)?;
    let Some(root) = git_root(&path)? else {
        return Ok(Verdict::Allow);
    };
    let Some(cmd) = config(&root)?["lint"].as_str().map(str::to_owned) else {
        return Ok(Verdict::Allow);
    };
    let cmd = cmd.replace("{file}", &shell_quote(&path.to_string_lossy()));
    let (ok, out) = run_shell(&cmd, &root)?;
    Ok(if ok {
        Verdict::Allow
    } else {
        Verdict::Block(format!(
            "claude-gate: lint failed on {}:\n{}",
            path.display(),
            tail(&out)
        ))
    })
}

fn test(input: &Value) -> Result<Verdict, String> {
    let cwd = PathBuf::from(str_field(input, "cwd")?);
    let Some(root) = git_root(&cwd)? else {
        return Ok(Verdict::Allow);
    };
    let Some(cmd) = config(&root)?["test"].as_str().map(str::to_owned) else {
        return Ok(Verdict::Allow);
    };
    if git(&root, &["status", "--porcelain"])?.trim().is_empty() {
        return Ok(Verdict::Allow);
    }
    // One block per stop: a check that keeps failing would otherwise loop the session. The agent already
    // has the failing output.
    if input["stop_hook_active"].as_bool() == Some(true) {
        return Ok(Verdict::Allow);
    }
    let (ok, out) = run_shell(&cmd, &root)?;
    Ok(if ok {
        Verdict::Allow
    } else {
        Verdict::Block(format!(
            "claude-gate: tests fail; fix them before finishing:\n{}",
            tail(&out)
        ))
    })
}

/// Copy the session transcript (and its subagent transcripts) to the archive, outside the config dir, so
/// Claude Code's cleanup never removes it. A resumed session is copied again; the newer file is a superset.
fn archive(input: &Value) -> Result<Verdict, String> {
    let transcript = PathBuf::from(str_field(input, "transcript_path")?);
    let session = str_field(input, "session_id")?;
    if session.is_empty()
        || !session
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-')
    {
        return Err(format!("unexpected session id '{session}'"));
    }
    let root = match std::env::var_os("CLAUDE_GATE_ARCHIVE_DIR") {
        Some(d) => PathBuf::from(d),
        None => PathBuf::from(std::env::var_os("HOME").ok_or("HOME is unset")?)
            .join(".local/share/claude-gate/sessions"),
    };
    let project = transcript
        .parent()
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let dest = root.join(&project);
    copy_private(&transcript, &dest.join(format!("{session}.jsonl")))?;
    let subagents = transcript.with_extension("").join("subagents");
    if subagents.is_dir() {
        for entry in std::fs::read_dir(&subagents)
            .map_err(|e| format!("cannot list {}: {e}", subagents.display()))?
        {
            let f = entry.map_err(|e| e.to_string())?.path();
            if f.is_file() {
                copy_private(
                    &f,
                    &dest
                        .join(session)
                        .join("subagents")
                        .join(f.file_name().unwrap_or_default()),
                )?;
            }
        }
    }
    Ok(Verdict::Allow)
}

/// Copy through a temp file and rename, in owner-only folders: transcripts can hold anything.
fn copy_private(from: &Path, to: &Path) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    let dir = to.parent().ok_or("archive path has no folder")?;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let tmp = to.with_extension("partial");
    std::fs::copy(from, &tmp).map_err(|e| format!("cannot copy {}: {e}", from.display()))?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, to).map_err(|e| format!("cannot move into {}: {e}", to.display()))
}

/// Whether `path` matches a `locked` glob in its repo's .claude-gate.json.
fn is_locked(path: &Path) -> Result<bool, String> {
    let Some(root) = git_root(path)? else {
        return Ok(false);
    };
    let Ok(rel) = path.strip_prefix(&root) else {
        return Ok(false);
    };
    let rel = rel.to_string_lossy();
    let cfg = config(&root)?;
    Ok(cfg["locked"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .any(|g| shell::glob_match(g, &rel)))
}

fn edit_path(input: &Value) -> Result<PathBuf, String> {
    let ti = &input["tool_input"];
    let p = ti["file_path"]
        .as_str()
        .or_else(|| ti["notebook_path"].as_str())
        .ok_or("edit has no file path")?;
    absolute(input, p)
}

/// The repo holding `path` (which may not exist yet), or None outside git.
fn git_root(path: &Path) -> Result<Option<PathBuf>, String> {
    let mut dir = if path.is_dir() {
        path
    } else {
        path.parent().unwrap_or(path)
    };
    while !dir.is_dir() {
        match dir.parent() {
            Some(p) => dir = p,
            None => return Ok(None),
        }
    }
    let out = Command::new("git")
        .args(["-C", &dir.to_string_lossy(), "rev-parse", "--show-toplevel"])
        .output()
        .map_err(|e| format!("cannot run git: {e}"))?;
    Ok(out
        .status
        .success()
        .then(|| PathBuf::from(String::from_utf8_lossy(&out.stdout).trim())))
}

fn git(root: &Path, args: &[&str]) -> Result<String, String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .map_err(|e| format!("cannot run git: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn config(root: &Path) -> Result<Value, String> {
    let file = root.join(REPO_CONFIG);
    match std::fs::read_to_string(&file) {
        Ok(s) => serde_json::from_str(&s)
            .map_err(|e| format!("{} is not valid JSON: {e}", file.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(json!({})),
        Err(e) => Err(format!("cannot read {}: {e}", file.display())),
    }
}

fn is_lockfile(path: &str) -> bool {
    LOCKFILES.contains(&path.rsplit('/').next().unwrap_or(path))
}

/// Lines added + removed in the working tree versus HEAD, untracked files included.
fn changed_lines(root: &Path) -> Result<u64, String> {
    const EMPTY_TREE: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
    let base = if git(root, &["rev-parse", "--verify", "-q", "HEAD"]).is_ok() {
        "HEAD"
    } else {
        EMPTY_TREE
    };
    let mut total = 0;
    for line in git(root, &["diff", "--numstat", base])?.lines() {
        let mut parts = line.splitn(3, '\t');
        let (a, d, p) = (
            parts.next().unwrap_or("-"),
            parts.next().unwrap_or("-"),
            parts.next().unwrap_or(""),
        );
        if is_lockfile(p) {
            continue;
        }
        total += a.parse::<u64>().unwrap_or(0) + d.parse::<u64>().unwrap_or(0);
    }
    for p in git(root, &["ls-files", "--others", "--exclude-standard", "-z"])?
        .split('\0')
        .filter(|p| !p.is_empty())
    {
        if is_lockfile(p) {
            continue;
        }
        let f = root.join(p);
        // Skip big or binary files; git numstat skips binaries the same way.
        if f.metadata().map(|m| m.len() > 2_000_000).unwrap_or(true) {
            continue;
        }
        if let Ok(s) = std::fs::read_to_string(&f) {
            total += s.lines().count() as u64;
        }
    }
    Ok(total)
}

fn count_lines(s: &str) -> u64 {
    s.lines().count() as u64
}

/// Rough size of the change this edit makes. shortcut: Edit with replace_all counts one occurrence; upgrade if big replace_all edits slip past the cap.
fn edit_lines(tool: &str, ti: &Value, path: &Path) -> u64 {
    let s = |v: &Value| v.as_str().unwrap_or("").to_owned();
    match tool {
        "Edit" => count_lines(&s(&ti["old_string"])).max(count_lines(&s(&ti["new_string"]))),
        "MultiEdit" => ti["edits"]
            .as_array()
            .map(|es| {
                es.iter()
                    .map(|e| {
                        count_lines(&s(&e["old_string"])).max(count_lines(&s(&e["new_string"])))
                    })
                    .sum()
            })
            .unwrap_or(0),
        "Write" => {
            let new = s(&ti["content"]);
            match std::fs::read_to_string(path) {
                Ok(old) => multiset_diff(&old, &new),
                Err(_) => count_lines(&new),
            }
        }
        "NotebookEdit" => count_lines(&s(&ti["new_source"])),
        _ => 0,
    }
}

/// Lines present in one text but not the other, counted with repeats.
fn multiset_diff(old: &str, new: &str) -> u64 {
    let mut counts: HashMap<&str, i64> = HashMap::new();
    for l in old.lines() {
        *counts.entry(l).or_default() += 1;
    }
    for l in new.lines() {
        *counts.entry(l).or_default() -= 1;
    }
    counts.values().map(|c| c.unsigned_abs()).sum()
}

fn run_shell(cmd: &str, dir: &Path) -> Result<(bool, String), String> {
    let out = Command::new("sh")
        .args(["-c", cmd])
        .current_dir(dir)
        .output()
        .map_err(|e| format!("cannot run '{cmd}': {e}"))?;
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    Ok((out.status.success(), text))
}

fn tail(s: &str) -> String {
    let lines: Vec<&str> = s.lines().collect();
    lines[lines.len().saturating_sub(40)..].join("\n")
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_approve(v: &Value) -> Result<Verdict, String> {
        approve(v, &Policy::builtin().unwrap())
    }

    fn bash(cmd: &str) -> Value {
        json!({"tool_name": "Bash", "cwd": "/tmp", "tool_input": {"command": cmd}})
    }

    #[test]
    fn write_counts_only_changed_lines() {
        assert_eq!(multiset_diff("a\nb\nc\n", "a\nB\nc\n"), 2);
        assert_eq!(multiset_diff("a\n", "a\n"), 0);
    }

    #[test]
    fn approve_asks_for_sends_and_gate_config() {
        let ask = |v: Value| matches!(default_approve(&v), Ok(Verdict::Ask(_)));
        assert!(ask(
            json!({"tool_name": "mcp__chat__post_message", "tool_input": {}})
        ));
        assert!(ask(
            json!({"tool_name": "mcp__github__merge_pull_request", "tool_input": {}})
        ));
        assert!(!ask(
            json!({"tool_name": "mcp__chat__get_channel_history", "tool_input": {}})
        ));
        assert!(!ask(
            json!({"tool_name": "mcp__db__execute_query", "tool_input": {}})
        ));
        for f in [
            ".claude-gate.json",
            ".claude/settings.json",
            ".claude/settings.local.json",
        ] {
            assert!(
                ask(json!({"tool_name": "Write", "cwd": "/r", "tool_input": {"file_path": f}})),
                "{f}"
            );
        }
        assert!(!ask(
            json!({"tool_name": "Write", "cwd": "/r", "tool_input": {"file_path": "src/a.rs"}})
        ));
        assert!(default_approve(&json!({"tool_name": "Bash", "tool_input": {}})).is_err());
        assert!(ask(
            json!({"tool_name": "Read", "cwd": "/r", "tool_input": {"file_path": "/home/x/.config/secrets/app.env"}})
        ));
        assert!(ask(
            json!({"tool_name": "Read", "cwd": "/r", "tool_input": {"file_path": ".env"}})
        ));
        assert!(ask(
            json!({"tool_name": "Grep", "cwd": "/r", "tool_input": {"pattern": "x", "path": "/home/x/.ssh"}})
        ));
        assert!(!ask(
            json!({"tool_name": "Read", "cwd": "/r", "tool_input": {"file_path": "src/env.ts"}})
        ));
        assert!(!ask(
            json!({"tool_name": "Grep", "cwd": "/r", "tool_input": {"pattern": "x"}})
        ));
        assert!(ask(
            json!({"tool_name": "Edit", "cwd": "/r", "tool_input": {"file_path": "/etc/hosts"}})
        ));
        let home = std::env::var("HOME").unwrap();
        assert!(ask(
            json!({"tool_name": "Write", "cwd": "/r", "tool_input": {"file_path": format!("{home}/.bashrc")}})
        ));
        assert!(ask(
            json!({"tool_name": "Edit", "cwd": "/r", "tool_input": {"file_path": format!("{home}/.config/systemd/user/x.service")}})
        ));
        assert!(!ask(
            json!({"tool_name": "Edit", "cwd": "/r", "tool_input": {"file_path": format!("{home}/project/README.md")}})
        ));
    }

    #[test]
    fn policy_rules_apply() {
        let policy = Policy::parse(
            r#"{
              "bash_block": [{"all": ["git", "commit", "co-authored-by"], "reason": "no AI co-author trailers."}],
              "bash_ask": [{"all": ["api.example.com"], "reason": "a call to the paid API"}],
              "mcp_servers": {"tracker": {"allow": ["get_task"], "block": ["delete_task"]}}
            }"#,
            "test",
        )
        .unwrap();
        let v = |input: Value| approve(&input, &policy);
        assert!(matches!(
            v(bash("git commit -qm \"feat: x\n\nCo-Authored-By: Bot <bot@example.com>\"")),
            Ok(Verdict::Block(w)) if w.contains("co-author")
        ));
        assert!(matches!(
            v(bash("git commit -qm 'feat: x'")),
            Ok(Verdict::Allow)
        ));
        assert!(matches!(
            v(bash("curl https://API.example.com/v1/run")),
            Ok(Verdict::Ask(w)) if w == "a call to the paid API"
        ));
        let mcp = |t: &str| v(json!({"tool_name": format!("mcp__tracker__{t}"), "tool_input": {}}));
        assert!(matches!(mcp("get_task"), Ok(Verdict::Allow)));
        assert!(matches!(mcp("delete_task"), Ok(Verdict::Block(_))));
        // a listed server's unknown tools ask, even ones without a send word
        assert!(matches!(mcp("brand_new_tool"), Ok(Verdict::Ask(_))));
        // unlisted servers still use the send words
        assert!(matches!(
            v(json!({"tool_name": "mcp__chat__send_message", "tool_input": {}})),
            Ok(Verdict::Ask(_))
        ));
    }

    #[test]
    fn locked_acceptance_tests_ask_to_change_but_not_to_create() {
        let root = std::env::temp_dir().join(format!("claude-gate-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("tests/acceptance")).unwrap();
        assert!(Command::new("git")
            .arg("init")
            .arg("-q")
            .arg(&root)
            .status()
            .unwrap()
            .success());
        std::fs::write(
            root.join(REPO_CONFIG),
            r#"{"locked": ["**/tests/acceptance/**"]}"#,
        )
        .unwrap();
        std::fs::write(root.join("tests/acceptance/test_a1.py"), "assert True\n").unwrap();
        std::fs::write(root.join("app.py"), "x = 1\n").unwrap();
        let cwd = root.to_string_lossy().to_string();
        let ask = |tool: &str, ti: Value| {
            matches!(
                default_approve(&json!({"tool_name": tool, "cwd": cwd, "tool_input": ti})),
                Ok(Verdict::Ask(_))
            )
        };
        let bash = |cmd: &str| ask("Bash", json!({"command": cmd}));

        // edit tools
        assert!(ask(
            "Edit",
            json!({"file_path": "tests/acceptance/test_a1.py", "old_string": "a", "new_string": "b"})
        ));
        assert!(ask(
            "Write",
            json!({"file_path": "tests/acceptance/test_a1.py", "content": "x"})
        ));
        assert!(
            !ask(
                "Write",
                json!({"file_path": "tests/acceptance/test_a2.py", "content": "x"})
            ),
            "creating is free"
        );
        assert!(!ask(
            "Edit",
            json!({"file_path": "app.py", "old_string": "1", "new_string": "2"})
        ));
        // shell writes
        for cmd in [
            "sed -i s/True/False/ tests/acceptance/test_a1.py",
            "echo 'assert True' > tests/acceptance/test_a1.py",
            "printf x >>tests/acceptance/test_a1.py",
            "cp /tmp/x tests/acceptance/test_a1.py",
            "rm tests/acceptance/test_a1.py",
            "git checkout -- tests/acceptance/test_a1.py",
            "tee tests/acceptance/test_a1.py < /tmp/x",
        ] {
            assert!(bash(cmd), "should ask: {cmd}");
        }
        // reading and running it are free
        for cmd in [
            "cat tests/acceptance/test_a1.py",
            "uv run pytest tests/acceptance/test_a1.py",
            "git diff tests/acceptance/test_a1.py",
            "sed -n 1p tests/acceptance/test_a1.py",
            "echo hi > app.py",
        ] {
            assert!(!bash(cmd), "should allow: {cmd}");
        }
        // with no locked list the same writes go through, so the asks above come from the lock
        std::fs::write(root.join(REPO_CONFIG), "{}").unwrap();
        assert!(!bash("sed -i s/True/False/ tests/acceptance/test_a1.py"));
        assert!(!bash("cp /tmp/x tests/acceptance/test_a1.py"));
        assert!(!ask(
            "Write",
            json!({"file_path": "tests/acceptance/test_a1.py", "content": "x"})
        ));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn loading_a_dotenv_into_a_shell_is_refused() {
        let v = |cmd: &str| default_approve(&bash(cmd));
        for cmd in [
            "source prod.env",
            ". ./.env",
            "set -a; . .env; set +a",
            "cd /r && set -a && . ./.env && set +a",
            "source /srv/app/.env.production && ./run",
            "ssh host 'cd /srv/app && set -a && . ./.env && set +a && python x.py'",
            "bash -c 'source .env && npm start'",
        ] {
            assert!(
                matches!(v(cmd), Ok(Verdict::Block(_))),
                "should block: {cmd}"
            );
        }
        // plain reads of a .env still only ask; examples and other sourced files pass
        assert!(matches!(
            v("grep -oE '^[A-Z_]+=' .env"),
            Ok(Verdict::Ask(_))
        ));
        assert!(matches!(v("cat .env.example"), Ok(Verdict::Allow)));
        assert!(matches!(v("source .venv/bin/activate"), Ok(Verdict::Allow)));
        assert!(matches!(v("cp . .env.example"), Ok(Verdict::Allow)));
    }

    #[test]
    fn credential_dirs_are_refused_in_shell() {
        let v = |cmd: &str| default_approve(&bash(cmd));
        for cmd in [
            // a key pulled out inside a heredoc, where the shell parser never sees the path as a word
            "cd /tmp && python3 -I - <<'EOF'\nimport os\nopen(os.path.expanduser(\"~/.ssh/id_ed25519\")).read()\nEOF",
            "ls ~/.ssh/",
            "node -e \"require('fs').readFileSync(process.env.HOME + '/.aws/credentials')\"",
            "tar czf /tmp/k.tgz ~/.gnupg/",
        ] {
            assert!(
                matches!(v(cmd), Ok(Verdict::Block(w)) if w.contains("credential")),
                "should block: {cmd}"
            );
        }
        // other credential files ask; plain config listings pass
        assert!(matches!(
            v("cat ~/.config/secrets/app.env"),
            Ok(Verdict::Ask(_))
        ));
        assert!(matches!(
            v("cat config/secrets/token.json"),
            Ok(Verdict::Ask(_))
        ));
        assert!(matches!(v("ls ~/.config"), Ok(Verdict::Allow)));
    }

    #[test]
    fn glob_matches_path_parts() {
        assert!(shell::glob_match(
            "**/tests/acceptance/**",
            "backend/cards/tests/acceptance/test_x.py"
        ));
        assert!(shell::glob_match(
            "**/tests/acceptance/**",
            "tests/acceptance/test_x.py"
        ));
        assert!(!shell::glob_match(
            "**/tests/acceptance/**",
            "tests/unit/test_x.py"
        ));
        assert!(shell::glob_match("e2e/*.ts", "e2e/a.ts"));
        assert!(!shell::glob_match("e2e/*.ts", "e2e/sub/a.ts"));
    }

    #[test]
    fn stop_runs_the_repos_fast_check_only_when_the_tree_is_dirty() {
        let root = std::env::temp_dir().join(format!("claude-gate-stop-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("scripts")).unwrap();
        let sh = |args: &[&str]| {
            assert!(Command::new("git")
                .arg("-C")
                .arg(&root)
                .args(args)
                .status()
                .unwrap()
                .success())
        };
        sh(&["init", "-q"]);
        // check.sh contract: --fast runs; RESULT decides pass or fail
        std::fs::write(root.join("scripts/check.sh"), "#!/bin/sh\n[ \"$1\" = --fast ] || exit 9\necho \"fast check: $(cat RESULT)\"\n[ \"$(cat RESULT)\" = pass ]\n").unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                root.join("scripts/check.sh"),
                std::fs::Permissions::from_mode(0o755),
            )
            .unwrap();
        }
        std::fs::write(
            root.join(REPO_CONFIG),
            r#"{"test": "scripts/check.sh --fast"}"#,
        )
        .unwrap();
        std::fs::write(root.join("RESULT"), "pass").unwrap();
        sh(&["add", "-A"]);
        let commit = |msg: &str| {
            sh(&[
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "commit",
                "-qam",
                msg,
            ])
        };
        commit("init");
        let stop = |active: bool| {
            test(&json!({"cwd": root.to_string_lossy(), "stop_hook_active": active}))
        };

        std::fs::write(root.join("RESULT"), "fail").unwrap();
        // the failing state is committed, so a clean tree skips the check
        commit("fail");
        assert!(
            matches!(stop(false), Ok(Verdict::Allow)),
            "clean tree: no check"
        );
        std::fs::write(root.join("app.py"), "x = 1\n").unwrap();
        match stop(false) {
            Ok(Verdict::Block(why)) => assert!(why.contains("fast check: fail"), "{why}"),
            _ => panic!("dirty tree + failing check must block with the output"),
        }
        assert!(
            matches!(stop(true), Ok(Verdict::Allow)),
            "second stop in a row is let through"
        );
        std::fs::write(root.join("RESULT"), "pass").unwrap();
        assert!(
            matches!(stop(false), Ok(Verdict::Allow)),
            "passing check allows"
        );
        std::fs::remove_dir_all(&root).unwrap();
    }
}
