use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodingAgentInfo {
    pub id: String,
    pub name: String,
    pub cli_bin: String,
    pub resolved_path: Option<String>,
    pub installed: bool,
    pub supports_prompt_launch: bool,
    pub supports_resume: bool,
}

struct CodingAgentDef {
    id: &'static str,
    name: &'static str,
    cli_bin: &'static str,
    supports_prompt_launch: bool,
    supports_resume: bool,
}

const CODING_AGENTS: &[CodingAgentDef] = &[
    CodingAgentDef {
        id: "claude",
        name: "Claude Code",
        cli_bin: "claude",
        supports_prompt_launch: true,
        supports_resume: true,
    },
    CodingAgentDef {
        id: "codex",
        name: "Codex",
        cli_bin: "codex",
        supports_prompt_launch: true,
        supports_resume: true,
    },
    CodingAgentDef {
        id: "gemini",
        name: "Gemini CLI",
        cli_bin: "gemini",
        supports_prompt_launch: true,
        supports_resume: false,
    },
    CodingAgentDef {
        id: "opencode",
        name: "OpenCode",
        cli_bin: "opencode",
        supports_prompt_launch: true,
        supports_resume: true,
    },
    CodingAgentDef {
        id: "cursor",
        name: "Cursor",
        cli_bin: "cursor",
        supports_prompt_launch: false,
        supports_resume: false,
    },
];

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

pub(crate) fn find_cli_binary(bin: &str) -> Option<PathBuf> {
    if let Ok(path_env) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_env) {
            let cand = dir.join(bin);
            if is_executable_file(&cand) {
                return Some(cand);
            }
        }
    }
    let home = dirs::home_dir();
    let mut extras: Vec<PathBuf> = vec![
        PathBuf::from("/opt/homebrew/bin"),
        PathBuf::from("/usr/local/bin"),
        PathBuf::from("/usr/bin"),
    ];
    if let Some(h) = home {
        extras.push(h.join(".local/bin"));
        extras.push(h.join(".npm-global/bin"));
        extras.push(h.join(".cargo/bin"));
        extras.push(h.join(".bun/bin"));
        extras.push(h.join(".opencode/bin"));
        extras.push(h.join("Library/pnpm"));
    }
    for dir in extras {
        let cand = dir.join(bin);
        if is_executable_file(&cand) {
            return Some(cand);
        }
    }
    None
}

pub fn detect_installed_coding_agents() -> Vec<CodingAgentInfo> {
    CODING_AGENTS
        .iter()
        .map(|def| {
            let resolved = find_cli_binary(def.cli_bin);
            CodingAgentInfo {
                id: def.id.to_string(),
                name: def.name.to_string(),
                cli_bin: def.cli_bin.to_string(),
                installed: resolved.is_some(),
                resolved_path: resolved.map(|p| p.display().to_string()),
                supports_prompt_launch: def.supports_prompt_launch,
                supports_resume: def.supports_resume,
            }
        })
        .collect()
}
