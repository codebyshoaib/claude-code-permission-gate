# claude-gate

A small Rust binary that Claude Code runs from its hooks. Before a tool call runs, it decides whether the
call can go ahead, needs a human to approve it, or is refused. It also caps the size of uncommitted
changes, runs the repo's lint command after each edit and its tests before the agent stops.

It is one binary with one dependency (`serde_json`). An `approve` call took about 1.1 ms on the author's
laptop (mean of 200 runs, process start included).

## What it does

| Mode       | Hook        | What happens |
|------------|-------------|--------------|
| `approve`  | PreToolUse  | Asks before `git push`, PR/issue writes through `gh`, merges, messages to chat APIs, deploys, publishes, recursive deletes, package installs, `sudo`, `ssh`, edits to system files and dotfiles, and any change to the gate's own config or Claude Code's `settings.json`. Refuses shell commands that read `~/.ssh/`, `~/.aws/credentials` or `~/.gnupg/`, and `source .env`. Asks before MCP tools whose names contain words such as `send`, `post`, `merge`, `delete`. |
| `diff-cap` | PreToolUse  | Refuses an edit that would push the uncommitted diff over a line cap (default 400; lockfiles not counted). |
| `lint`     | PostToolUse | Runs the repo's lint command on the edited file; a failure is fed back to the agent. |
| `test`     | Stop        | If the tree is dirty, runs the repo's test command; a failure stops the agent from finishing (once per stop, so it cannot loop). |
| `archive`  | SessionEnd  | Copies the session transcript (and subagent transcripts) to `~/.local/share/claude-gate/sessions/`, owner-only, so Claude Code's cleanup does not delete them. Set `CLAUDE_GATE_ARCHIVE_DIR` to change the folder. |

"Ask" means the hook returns `permissionDecision: "ask"`, so Claude Code shows its normal approval prompt
with the gate's reason. "Refuse" means exit code 2, so the call does not run and the reason goes back to
the agent.

### Fail closed

Every error inside the binary (bad JSON on stdin, a missing field, an unreadable or malformed policy, a
command the shell parser cannot read) exits 2, which blocks the call. The hook commands below end in
`|| exit 2`, so a missing or crashing binary also blocks instead of letting the call through.

## Threat model

The gate is for an agent that means well and makes a consequential mistake: pushes to the wrong branch,
posts to a channel, deploys, deletes a folder, reads a key file into its context, or edits its own hook
settings to get past a block. It puts a human in front of those calls.

It stops:

- the commands and tools listed above, including when wrapped in `bash -c`, `eval`, `sudo`, `env`,
  `timeout`, `xargs`, pipes, subshells and `$(...)`;
- the agent switching the gate off: changes to `.claude/settings*.json`, `.claude-gate.json` or
  `~/.config/claude-gate/` ask, whether made with the edit tools or the shell, and edits to anything
  under `~/.claude/` ask;
- changes to files you mark as locked (for example acceptance tests) in `.claude-gate.json`;
- its own failures: a crash, a bad config or a missing binary blocks.

It does not stop:

- an agent that writes a script to a file and then runs it. The gate reads command text, not behaviour:
  `python deploy.py` passes even if `deploy.py` pushes. Network calls made from inside code
  (`requests.post(...)`) are not seen either.
- MCP tools that change things under a name with none of the ask words. List such servers under
  `mcp_servers` so every tool you have not allowed asks.
- a hook that times out. Claude Code treats a timeout as a non-blocking error, so keep the timeouts
  generous.
- a person approving a prompt without reading it.
- anything outside Claude Code's hooks: other agents, your own shell, a different settings scope that
  does not include these hooks.
- a malicious repo. The `lint` and `test` commands in a repo's `.claude-gate.json` run as you when the
  agent edits or stops there, like a Makefile would. Do not run agents in repos you do not trust.

It is not a sandbox. Run untrusted work in a container or VM.

## Install

Needs a Rust toolchain and `git`. From a checkout of this repo:

```sh
cargo install --path .
```

This puts the binary at `~/.cargo/bin/claude-gate`. Optionally copy the default policy to edit it:

```sh
mkdir -p ~/.config/claude-gate && cp policy.default.json ~/.config/claude-gate/policy.json
```

## Wire it into Claude Code

Add this to `~/.claude/settings.json` (all projects) or a project's `.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|Read|Grep|Glob|Edit|Write|MultiEdit|NotebookEdit|mcp__.*",
        "hooks": [{ "type": "command", "command": "\"$HOME/.cargo/bin/claude-gate\" approve || exit 2", "timeout": 10 }]
      },
      {
        "matcher": "Edit|Write|MultiEdit|NotebookEdit",
        "hooks": [{ "type": "command", "command": "\"$HOME/.cargo/bin/claude-gate\" diff-cap || exit 2", "timeout": 10 }]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "Edit|Write|MultiEdit|NotebookEdit",
        "hooks": [{ "type": "command", "command": "\"$HOME/.cargo/bin/claude-gate\" lint || exit 2", "timeout": 120 }]
      }
    ],
    "Stop": [
      {
        "hooks": [{ "type": "command", "command": "\"$HOME/.cargo/bin/claude-gate\" test || exit 2", "timeout": 600 }]
      }
    ],
    "SessionEnd": [
      {
        "hooks": [{ "type": "command", "command": "\"$HOME/.cargo/bin/claude-gate\" archive", "timeout": 60 }]
      }
    ]
  }
}
```

Leave out any mode you do not want; each is independent. `archive` has no `|| exit 2` because a
SessionEnd hook cannot block anything.

To check the wiring, start a session in a scratch repo and ask Claude to run `git push`. You should get an
approval prompt that starts with `claude-gate:`.

## Example: `git push`

What Claude Code sends the hook, and what the gate answers with the default policy:

```console
$ echo '{"tool_name":"Bash","tool_input":{"command":"git push origin main"}}' | claude-gate approve
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask","permissionDecisionReason":"claude-gate: git push needs your approval."}}
$ echo $?
0
```

To refuse pushes outright instead of asking, add a rule to `~/.config/claude-gate/policy.json`:

```json
{ "bash_block": [{ "all": ["git", "push"], "reason": "pushing is off on this machine." }] }
```

```console
$ echo '{"tool_name":"Bash","tool_input":{"command":"git push origin main"}}' | claude-gate approve
claude-gate: pushing is off on this machine.
$ echo $?
2
```

## Policy

The `approve` mode reads its policy from the first of:

1. the file named by `CLAUDE_GATE_POLICY` (it must exist);
2. `$XDG_CONFIG_HOME/claude-gate/policy.json`, by default `~/.config/claude-gate/policy.json`;
3. the built-in default, which is `policy.default.json` in this repo, compiled into the binary.

Your file is laid over the default: keys you leave out keep their default value, so a policy can be as
short as one key. Keys starting with `_` are comments. An unknown key, a wrong type or an empty match
string is an error, and errors block every call until fixed, so a typo cannot quietly weaken the policy.

| Key | Type | Meaning |
|-----|------|---------|
| `mcp_ask_words` | list of strings | An MCP tool `mcp__<server>__<tool>` asks when `<tool>` contains one of these. |
| `mcp_servers` | object | Per server: `{"allow": [...], "block": [...]}`. Listed tools run or are refused; every other tool of that server asks, including tools added later. |
| `message_hosts` | list of strings | A `curl`, `wget`, `http` or `xh` call naming one of these hosts asks. |
| `bash_block` | list of rules | Shell commands refused outright. |
| `bash_ask` | list of rules | Shell commands that ask, on top of the built-in rules. |
| `credential_dirs` | list of strings | A shell command containing one of these is refused. Case-sensitive. |

A rule is `{"all": ["word", ...], "reason": "..."}`. It matches when the command contains every string in
`all`, compared case-insensitively. Matching is on substrings of the whole command text, so keep the
strings specific.

Examples:

```json
{
  "_note": "my policy",
  "bash_block": [
    { "all": ["git", "commit", "co-authored-by"], "reason": "commit messages carry no co-author trailers." },
    { "all": ["gmail.googleapis.com", "/send"], "reason": "the agent drafts mail; a person sends it." }
  ],
  "bash_ask": [
    { "all": ["api.example.com"], "reason": "a call to the paid API" }
  ],
  "mcp_servers": {
    "tracker": { "allow": ["get_task", "list_tasks"], "block": ["delete_task"] }
  }
}
```

The built-in shell rules (git, gh, deploy tools, package managers, deletions, `sudo`, `ssh`, credential
files, gate config) are in `src/shell.rs`. They are code, not policy, because the parser that reads
wrapped and nested commands lives there.

## Per-repo settings

`diff-cap`, `lint`, `test` and the locked-file check read `.claude-gate.json` at the repo root. All keys
are optional; with no file, only the default diff cap applies.

```json
{
  "lint": "ruff check {file}",
  "test": "scripts/check.sh --fast",
  "diff_cap": 400,
  "locked": ["**/tests/acceptance/**"]
}
```

- `lint`: run after each edit; `{file}` is replaced by the quoted path of the edited file.
- `test`: run at Stop when `git status` shows changes. Keep it fast.
- `diff_cap`: lines added plus removed versus `HEAD`, untracked files included.
- `locked`: globs (`**` spans folders, `*` and `?` stay within one). Creating a matching file is free;
  changing an existing one, through an edit tool or a shell command, asks.

Changing `.claude-gate.json` itself asks.

## Development

```sh
cargo test
```

Unit tests cover the shell parser and policy; `tests/hooks.rs` runs the built binary with real hook
payloads, including the fail-closed cases.

## License

MIT. See `LICENSE`.
