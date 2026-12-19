//! End-to-end checks of the built binary: hook JSON in on stdin, exit code and output checked, the way
//! Claude Code calls it. HOME points at a temp dir so a developer's own policy file is never read.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

struct Tmp(PathBuf);
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn tmp(name: &str) -> Tmp {
    let d = std::env::temp_dir().join(format!("claude-gate-it-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    Tmp(d)
}

/// Runs `claude-gate <mode>` with `payload` on stdin; returns (exit code, stdout + stderr).
fn gate(home: &Path, mode: &str, payload: &str, env: &[(&str, &str)]) -> (i32, String) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_claude-gate"));
    cmd.arg(mode)
        .env("HOME", home)
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("CLAUDE_GATE_POLICY")
        .env_remove("CLAUDE_CONFIG_DIR")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(payload.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.code().unwrap_or(-1), text)
}

fn expect(home: &Path, mode: &str, code: i32, payload: &str, contains: &str) {
    let (c, out) = gate(home, mode, payload, &[]);
    assert_eq!(
        c, code,
        "{mode} exited {c}, want {code}, for {payload}: {out}"
    );
    assert!(
        out.contains(contains),
        "{mode} output lacks '{contains}' for {payload}: {out}"
    );
}

fn git(repo: &Path, args: &[&str]) {
    let ok = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["-c", "user.name=t", "-c", "user.email=t@t"])
        .args(args)
        .status()
        .unwrap()
        .success();
    assert!(ok, "git {args:?}");
}

fn repo(t: &Tmp) -> PathBuf {
    let r = t.0.join("repo");
    std::fs::create_dir_all(&r).unwrap();
    git(&r, &["init", "-q"]);
    let ten: String = (1..=10).map(|i| format!("{i}\n")).collect();
    std::fs::write(r.join("a.txt"), ten).unwrap();
    git(&r, &["add", "."]);
    git(&r, &["commit", "-qm", "init"]);
    r
}

#[test]
fn approve_payloads() {
    let t = tmp("approve");
    let h = &t.0;
    expect(
        h,
        "approve",
        0,
        r#"{"tool_name":"Bash","tool_input":{"command":"cd x && git push"}}"#,
        r#""permissionDecision":"ask""#,
    );
    let (c, out) = gate(
        h,
        "approve",
        r#"{"tool_name":"Bash","tool_input":{"command":"git status"}}"#,
        &[],
    );
    assert_eq!(
        (c, out.as_str()),
        (0, ""),
        "git status should pass silently"
    );
    expect(
        h,
        "approve",
        0,
        r#"{"tool_name":"mcp__chat__post_message","tool_input":{}}"#,
        r#""ask""#,
    );
    expect(
        h,
        "approve",
        2,
        r#"{"tool_name":"Bash","tool_input":{"command":"cat ~/.ssh/id_rsa"}}"#,
        "credential",
    );
    // fail closed on anything unexpected
    expect(h, "approve", 2, "not json", "blocked");
    expect(
        h,
        "approve",
        2,
        r#"{"tool_name":"Bash","tool_input":{}}"#,
        "blocked",
    );
    expect(h, "nonsense", 2, "{}", "unknown mode");
}

#[test]
fn policy_file_is_read_and_a_bad_one_blocks() {
    let t = tmp("policy");
    let h = &t.0;
    let push = r#"{"tool_name":"Bash","tool_input":{"command":"git push origin main"}}"#;
    let dir = h.join(".config/claude-gate");
    std::fs::create_dir_all(&dir).unwrap();

    std::fs::write(dir.join("policy.json"), r#"{"bash_block": [{"all": ["git", "push"], "reason": "pushes are off on this machine."}]}"#).unwrap();
    expect(h, "approve", 2, push, "pushes are off on this machine.");

    std::fs::write(dir.join("policy.json"), "{bad").unwrap();
    expect(h, "approve", 2, push, "not valid JSON");
    std::fs::write(dir.join("policy.json"), r#"{"bash_blok": []}"#).unwrap();
    expect(h, "approve", 2, push, "unknown key");

    // an explicitly named policy must exist
    let missing = h.join("nope.json");
    let (c, out) = gate(
        h,
        "approve",
        push,
        &[("CLAUDE_GATE_POLICY", missing.to_str().unwrap())],
    );
    assert!(c == 2 && out.contains("cannot read policy"), "{c}: {out}");

    // the shipped default file is the built-in default
    let shipped = concat!(env!("CARGO_MANIFEST_DIR"), "/policy.default.json");
    let (c, out) = gate(h, "approve", push, &[("CLAUDE_GATE_POLICY", shipped)]);
    assert!(
        c == 0 && out.contains(r#""permissionDecision":"ask""#),
        "{c}: {out}"
    );
}

#[test]
fn diff_cap_payloads() {
    let t = tmp("diffcap");
    let h = &t.0;
    let r = repo(&t);
    let rs = r.to_str().unwrap();
    std::fs::write(r.join(".claude-gate.json"), r#"{"diff_cap": 5}"#).unwrap();
    expect(
        h,
        "diff-cap",
        0,
        &format!(
            r#"{{"tool_name":"Edit","cwd":"{rs}","tool_input":{{"file_path":"a.txt","old_string":"1","new_string":"one"}}}}"#
        ),
        "",
    );
    let twenty: String = (1..=20).map(|i| format!("{i}\\n")).collect();
    expect(
        h,
        "diff-cap",
        2,
        &format!(
            r#"{{"tool_name":"Write","cwd":"{rs}","tool_input":{{"file_path":"{rs}/new.txt","content":"{twenty}"}}}}"#
        ),
        "cap 5",
    );
    expect(
        h,
        "diff-cap",
        0,
        r#"{"tool_name":"Write","cwd":"/","tool_input":{"file_path":"/nonexistent-dir/x.txt","content":"a"}}"#,
        "",
    );
    std::fs::write(r.join(".claude-gate.json"), "{bad").unwrap();
    expect(
        h,
        "diff-cap",
        2,
        &format!(
            r#"{{"tool_name":"Edit","cwd":"{rs}","tool_input":{{"file_path":"a.txt","old_string":"1","new_string":"2"}}}}"#
        ),
        "not valid JSON",
    );
}

#[test]
fn lint_and_test_payloads() {
    let t = tmp("linttest");
    let h = &t.0;
    let r = repo(&t);
    let rs = r.to_str().unwrap();
    std::fs::write(
        r.join(".claude-gate.json"),
        r#"{"lint": "grep -q ok {file}", "test": "test ! -e broken"}"#,
    )
    .unwrap();
    git(&r, &["add", "."]);
    git(&r, &["commit", "-qm", "cfg"]);
    std::fs::write(r.join("good.txt"), "ok\n").unwrap();
    std::fs::write(r.join("bad.txt"), "no\n").unwrap();
    expect(
        h,
        "lint",
        0,
        &format!(r#"{{"cwd":"{rs}","tool_input":{{"file_path":"{rs}/good.txt"}}}}"#),
        "",
    );
    expect(
        h,
        "lint",
        2,
        &format!(r#"{{"cwd":"{rs}","tool_input":{{"file_path":"{rs}/bad.txt"}}}}"#),
        "lint failed",
    );
    std::fs::remove_file(r.join("good.txt")).unwrap();
    std::fs::remove_file(r.join("bad.txt")).unwrap();
    std::fs::write(r.join("broken"), "").unwrap();
    expect(h, "test", 2, &format!(r#"{{"cwd":"{rs}"}}"#), "tests fail");
    std::fs::remove_file(r.join("broken")).unwrap();
    expect(h, "test", 0, &format!(r#"{{"cwd":"{rs}"}}"#), "");
}

#[test]
fn archive_copies_transcripts_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let t = tmp("archive");
    let h = &t.0;
    let a = h.join("archive");
    let proj = h.join("projects/-home-x-repo");
    std::fs::create_dir_all(proj.join("s-1/subagents")).unwrap();
    std::fs::write(proj.join("s-1.jsonl"), "{\"turn\":1}\n").unwrap();
    std::fs::write(proj.join("s-1/subagents/agent-a.jsonl"), "{\"sub\":1}\n").unwrap();
    let arch = |session: &str| {
        let payload = format!(
            r#"{{"session_id":"{session}","transcript_path":"{}"}}"#,
            proj.join("s-1.jsonl").display()
        );
        gate(
            h,
            "archive",
            &payload,
            &[("CLAUDE_GATE_ARCHIVE_DIR", a.to_str().unwrap())],
        )
        .0
    };
    assert_eq!(arch("s-1"), 0);
    let dest = a.join("-home-x-repo");
    assert_eq!(
        std::fs::read_to_string(dest.join("s-1.jsonl")).unwrap(),
        "{\"turn\":1}\n"
    );
    assert!(
        dest.join("s-1/subagents/agent-a.jsonl").is_file(),
        "subagent transcript not archived"
    );
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&dest.join("s-1.jsonl")), 0o600);
    assert_eq!(mode(&dest), 0o700);
    // a resumed session is copied again
    std::fs::write(proj.join("s-1.jsonl"), "{\"turn\":1}\n{\"turn\":2}\n").unwrap();
    assert_eq!(arch("s-1"), 0);
    assert_eq!(
        std::fs::read_to_string(dest.join("s-1.jsonl"))
            .unwrap()
            .lines()
            .count(),
        2
    );
    assert_eq!(arch("../evil"), 2, "bad session id accepted");
}
