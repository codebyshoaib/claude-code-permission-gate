//! The user's policy for the `approve` hook: which MCP tools and shell commands need a human on top of
//! the built-in rules. Read from $CLAUDE_GATE_POLICY, else $XDG_CONFIG_HOME/claude-gate/policy.json
//! (default ~/.config/claude-gate/policy.json), else the built-in default. A policy that is present but
//! unreadable or malformed is an error, so the call is blocked rather than run under a guessed policy.

use serde_json::{Map, Value};
use std::collections::HashMap;
use std::path::PathBuf;

pub const DEFAULT: &str = include_str!("../policy.default.json");
const KEYS: &[&str] = &[
    "mcp_ask_words",
    "mcp_servers",
    "message_hosts",
    "bash_block",
    "bash_ask",
    "credential_dirs",
];

/// Matches a command that contains every string in `all` (both sides lowercased).
pub struct Rule {
    pub all: Vec<String>,
    pub reason: String,
}

impl Rule {
    pub fn matches(&self, lower_cmd: &str) -> bool {
        self.all.iter().all(|s| lower_cmd.contains(s.as_str()))
    }
}

pub struct Server {
    pub allow: Vec<String>,
    pub block: Vec<String>,
}

pub struct Policy {
    pub mcp_ask_words: Vec<String>,
    pub mcp_servers: HashMap<String, Server>,
    pub message_hosts: Vec<String>,
    pub bash_block: Vec<Rule>,
    pub bash_ask: Vec<Rule>,
    pub credential_dirs: Vec<String>,
}

impl Policy {
    pub fn load() -> Result<Policy, String> {
        if let Some(p) = std::env::var_os("CLAUDE_GATE_POLICY").filter(|p| !p.is_empty()) {
            let p = PathBuf::from(p);
            let text = std::fs::read_to_string(&p)
                .map_err(|e| format!("cannot read policy {}: {e}", p.display()))?;
            return Policy::parse(&text, &p.display().to_string());
        }
        let base = match std::env::var_os("XDG_CONFIG_HOME").filter(|d| !d.is_empty()) {
            Some(d) => PathBuf::from(d),
            None => PathBuf::from(std::env::var_os("HOME").ok_or("HOME is unset")?).join(".config"),
        };
        let p = base.join("claude-gate/policy.json");
        match std::fs::read_to_string(&p) {
            Ok(text) => Policy::parse(&text, &p.display().to_string()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Policy::builtin(),
            Err(e) => Err(format!("cannot read policy {}: {e}", p.display())),
        }
    }

    pub fn builtin() -> Result<Policy, String> {
        Policy::parse("{}", "built-in policy")
    }

    /// Parses `text` over the built-in default: keys it leaves out keep their default value.
    pub fn parse(text: &str, from: &str) -> Result<Policy, String> {
        let bad = |what: String| format!("policy {from}: {what}");
        let obj = |text: &str| -> Result<Map<String, Value>, String> {
            match serde_json::from_str::<Value>(text) {
                Ok(Value::Object(o)) => Ok(o),
                Ok(_) => Err(bad("must be a JSON object".into())),
                Err(e) => Err(bad(format!("not valid JSON: {e}"))),
            }
        };
        let mut merged = obj(DEFAULT)?;
        for (k, v) in obj(text)? {
            if !k.starts_with('_') && !KEYS.contains(&k.as_str()) {
                return Err(bad(format!("unknown key '{k}'")));
            }
            merged.insert(k, v);
        }
        let list = |key: &str, v: &Value, lower: bool| -> Result<Vec<String>, String> {
            let err = || bad(format!("'{key}' must be a list of strings"));
            v.as_array()
                .ok_or_else(err)?
                .iter()
                .map(|x| {
                    let s = x.as_str().ok_or_else(err)?;
                    if s.is_empty() {
                        return Err(bad(format!(
                            "'{key}' has an empty string, which matches everything"
                        )));
                    }
                    Ok(if lower {
                        s.to_lowercase()
                    } else {
                        s.to_string()
                    })
                })
                .collect()
        };
        let rules = |key: &str| -> Result<Vec<Rule>, String> {
            let err = || {
                bad(format!(
                    "'{key}' must be a list of {{\"all\": [strings], \"reason\": string}}"
                ))
            };
            merged[key]
                .as_array()
                .ok_or_else(err)?
                .iter()
                .map(|r| {
                    let all = list(&format!("{key}[].all"), &r["all"], true)?;
                    let reason = r["reason"].as_str().ok_or_else(err)?.to_string();
                    if all.is_empty() {
                        return Err(err());
                    }
                    Ok(Rule { all, reason })
                })
                .collect()
        };
        let mut mcp_servers = HashMap::new();
        for (name, s) in merged["mcp_servers"]
            .as_object()
            .ok_or_else(|| bad("'mcp_servers' must be an object".into()))?
        {
            for k in s.as_object().map(|o| o.keys()).into_iter().flatten() {
                if !k.starts_with('_') && k != "allow" && k != "block" {
                    return Err(bad(format!("mcp_servers.{name}: unknown key '{k}'")));
                }
            }
            let side = |k: &str| match &s[k] {
                Value::Null => Ok(vec![]),
                v => list(&format!("mcp_servers.{name}.{k}"), v, true),
            };
            mcp_servers.insert(
                name.clone(),
                Server {
                    allow: side("allow")?,
                    block: side("block")?,
                },
            );
        }
        Ok(Policy {
            mcp_ask_words: list("mcp_ask_words", &merged["mcp_ask_words"], true)?,
            mcp_servers,
            message_hosts: list("message_hosts", &merged["message_hosts"], true)?,
            bash_block: rules("bash_block")?,
            bash_ask: rules("bash_ask")?,
            credential_dirs: list("credential_dirs", &merged["credential_dirs"], false)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::Policy;

    #[test]
    fn builtin_policy_parses() {
        let p = Policy::builtin().unwrap();
        assert!(p.mcp_ask_words.contains(&"send".to_string()));
        assert!(p.credential_dirs.contains(&".ssh/".to_string()));
        assert!(p.bash_block.is_empty() && p.mcp_servers.is_empty());
    }

    #[test]
    fn left_out_keys_keep_defaults() {
        let p = Policy::parse(
            r#"{"bash_ask": [{"all": ["kubectl"], "reason": "k"}]}"#,
            "t",
        )
        .unwrap();
        assert_eq!(p.bash_ask.len(), 1);
        assert!(!p.mcp_ask_words.is_empty() && !p.message_hosts.is_empty());
    }

    #[test]
    fn malformed_policies_are_errors() {
        for bad in [
            "not json",
            "[]",
            r#"{"bash_blok": []}"#,
            r#"{"mcp_ask_words": "send"}"#,
            r#"{"mcp_ask_words": [""]}"#,
            r#"{"bash_block": [{"all": [], "reason": "x"}]}"#,
            r#"{"bash_block": [{"all": ["x"]}]}"#,
            r#"{"mcp_servers": {"s": {"alow": ["x"]}}}"#,
            r#"{"mcp_servers": {"s": {"allow": "x"}}}"#,
        ] {
            assert!(Policy::parse(bad, "t").is_err(), "should reject: {bad}");
        }
        assert!(Policy::parse(r#"{"_note": "comments are fine"}"#, "t").is_ok());
    }
}
