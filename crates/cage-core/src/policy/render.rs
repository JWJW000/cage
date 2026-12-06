use super::eval::{inspect_repo_policy, trust_repo_policy};
use super::{RepoPolicyReport, RepoPolicySpec};
use crate::{CageError, Result};
use std::fs;
use std::path::PathBuf;

fn toml_escape_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 || c == '\u{7f}' => {
                out.push_str(&format!("\\u{:04X}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

fn render_toml_string_array(items: &[String]) -> String {
    let quoted: Vec<String> = items
        .iter()
        .map(|s| format!("\"{}\"", toml_escape_str(s)))
        .collect();
    format!("[{}]", quoted.join(", "))
}

/// Render a clean, human-editable `.cage.toml` document from a `RepoPolicySpec`.
pub fn render_repo_policy_toml(spec: &RepoPolicySpec) -> String {
    let mut out = String::new();
    out.push_str("# Cage 仓库级安全与预算策略 (.cage.toml)\n");
    out.push_str("# 仅收紧项默认生效；放宽项需显式执行 `cage policy trust` 后解锁\n\n");

    let has_sandbox = spec.sandbox_profile.is_some()
        || spec.env_policy.is_some()
        || !spec.protected_write_paths.is_empty()
        || !spec.allowed_write_paths.is_empty()
        || !spec.pass_env.is_empty();
    if has_sandbox {
        out.push_str("[sandbox]\n");
        if let Some(ref p) = spec.sandbox_profile {
            out.push_str(&format!("profile = \"{}\"\n", toml_escape_str(p)));
        }
        if let Some(ref ep) = spec.env_policy {
            out.push_str(&format!("env_policy = \"{}\"\n", toml_escape_str(ep)));
        }
        if !spec.protected_write_paths.is_empty() {
            out.push_str(&format!(
                "protected_write_paths = {}\n",
                render_toml_string_array(&spec.protected_write_paths)
            ));
        }
        if !spec.allowed_write_paths.is_empty() {
            out.push_str(&format!(
                "allowed_write_paths = {}\n",
                render_toml_string_array(&spec.allowed_write_paths)
            ));
        }
        if !spec.pass_env.is_empty() {
            out.push_str(&format!(
                "pass_env = {}\n",
                render_toml_string_array(&spec.pass_env)
            ));
        }
        out.push('\n');
    }

    if !spec.blocked_command_patterns.is_empty() {
        out.push_str("[guard]\n");
        out.push_str(&format!(
            "blocked_command_patterns = {}\n\n",
            render_toml_string_array(&spec.blocked_command_patterns)
        ));
    }

    if spec.has_mcp_server_allowlist() || !spec.mcp_tool_rules.is_empty() {
        out.push_str("[mcp]\n");
        if spec.has_mcp_server_allowlist() {
            out.push_str(&format!(
                "allowed_servers = {}\n",
                render_toml_string_array(&spec.allowed_mcp_servers)
            ));
        }
        if !spec.mcp_tool_rules.is_empty() {
            out.push_str(&format!(
                "tool_rules = {}\n",
                render_toml_string_array(&spec.mcp_tool_rules)
            ));
        }
        out.push('\n');
    }

    if spec.daily_budget_usd.is_some() || spec.monthly_budget_usd.is_some() {
        out.push_str("[budget]\n");
        if let Some(d) = spec.daily_budget_usd {
            if d.is_finite() && d > 0.0 {
                out.push_str(&format!("daily_usd = {d:.2}\n"));
            }
        }
        if let Some(m) = spec.monthly_budget_usd {
            if m.is_finite() && m > 0.0 {
                out.push_str(&format!("monthly_usd = {m:.2}\n"));
            }
        }
        out.push('\n');
    }

    out
}

/// Build a curated `.cage.toml` policy preset: `"strict"` | `"balanced"` | `"review"`.
pub fn preset_repo_policy_spec(preset: &str) -> Result<RepoPolicySpec> {
    match preset.trim().to_ascii_lowercase().as_str() {
        "strict" => Ok(RepoPolicySpec {
            sandbox_profile: Some("strict".into()),
            env_policy: Some("scrub".into()),
            protected_write_paths: vec![".github/workflows/".into(), "infra/".into()],
            allowed_write_paths: Vec::new(),
            pass_env: Vec::new(),
            blocked_command_patterns: vec!["terraform destroy".into(), "kubectl delete".into()],
            allowed_mcp_servers: Vec::new(),
            allowed_mcp_servers_enforced: false,
            mcp_tool_rules: Vec::new(),
            nested_mcp_tool_rule_layers: Vec::new(),
            daily_budget_usd: Some(15.0),
            monthly_budget_usd: None,
        }),
        "balanced" | "default" | "" => Ok(RepoPolicySpec {
            sandbox_profile: Some("workspace".into()),
            env_policy: Some("scrub".into()),
            protected_write_paths: vec![".github/workflows/".into()],
            allowed_write_paths: Vec::new(),
            pass_env: Vec::new(),
            blocked_command_patterns: vec!["terraform destroy".into()],
            allowed_mcp_servers: Vec::new(),
            allowed_mcp_servers_enforced: false,
            mcp_tool_rules: Vec::new(),
            nested_mcp_tool_rule_layers: Vec::new(),
            daily_budget_usd: Some(25.0),
            monthly_budget_usd: None,
        }),
        "review" | "readonly" | "read-only" => Ok(RepoPolicySpec {
            sandbox_profile: Some("review".into()),
            env_policy: Some("scrub".into()),
            protected_write_paths: vec!["infra/".into(), ".github/workflows/".into()],
            allowed_write_paths: Vec::new(),
            pass_env: Vec::new(),
            blocked_command_patterns: vec!["git push".into(), "terraform apply".into()],
            allowed_mcp_servers: Vec::new(),
            allowed_mcp_servers_enforced: false,
            mcp_tool_rules: Vec::new(),
            nested_mcp_tool_rule_layers: Vec::new(),
            daily_budget_usd: Some(10.0),
            monthly_budget_usd: None,
        }),
        other => Err(CageError::Command(format!(
            "不支持的策略模板 `{other}`，可选：strict | balanced | review"
        ))),
    }
}

/// Write a `RepoPolicySpec` into `<project_path>/.cage.toml` safely (no symlink overwrite).
pub fn write_repo_policy_spec(
    project_path: &str,
    spec: &RepoPolicySpec,
    force: bool,
    auto_trust: bool,
) -> Result<RepoPolicyReport> {
    let root = fs::canonicalize(project_path).unwrap_or_else(|_| PathBuf::from(project_path));
    if !root.is_dir() {
        return Err(CageError::NotFound(format!(
            "仓库目录不存在：{}",
            root.display()
        )));
    }
    let policy_path = root.join(".cage.toml");
    if let Ok(meta) = fs::symlink_metadata(&policy_path) {
        if meta.file_type().is_symlink() {
            return Err(CageError::SafetyBlocked(
                "拒绝覆盖符号链接 .cage.toml".into(),
            ));
        }
        if !force {
            return Err(CageError::Command(format!(
                "{} 已存在，如需覆盖请传入 --force",
                policy_path.display()
            )));
        }
    }
    let toml_text = render_repo_policy_toml(spec);
    let tmp_path = root.join(format!(
        ".cage.toml.tmp.{}.{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    {
        use std::io::Write;
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW).mode(0o644);
        }
        let mut f = opts.open(&tmp_path)?;
        if let Err(e) = f.write_all(toml_text.as_bytes()).and_then(|_| f.sync_all()) {
            let _ = fs::remove_file(&tmp_path);
            return Err(CageError::Io(e));
        }
    }
    if let Ok(meta) = fs::symlink_metadata(&policy_path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            let _ = fs::remove_file(&tmp_path);
            return Err(CageError::SafetyBlocked(
                "拒绝覆盖符号链接或非常规 .cage.toml".into(),
            ));
        }
    }
    if let Err(e) = fs::rename(&tmp_path, &policy_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CageError::Io(e));
    }
    let root_str = root.display().to_string();
    if auto_trust {
        // Never conflate file-overwrite `--force` with trust `--force` bypassing danger preflight.
        trust_repo_policy(&root_str, false)
    } else {
        inspect_repo_policy(&root_str)
    }
}

/// Initialize `<project_path>/.cage.toml` from a preset template (`strict` | `balanced` | `review`).
pub fn init_repo_policy(
    project_path: &str,
    preset: &str,
    force: bool,
    auto_trust: bool,
) -> Result<RepoPolicyReport> {
    let spec = preset_repo_policy_spec(preset)?;
    write_repo_policy_spec(project_path, &spec, force, auto_trust)
}
