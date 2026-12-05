use crate::guard;
use crate::mcp;
use crate::{CageError, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UninstallActionItem {
    /// "app_bundle" | "cli_binary" | "npm_package" | "brew_package" | "guard_hook" | "config_dir" | "config_file"
    pub kind: String,
    pub label: String,
    pub path: String,
    pub size_bytes: u64,
    pub is_program: bool,
    pub is_symlink: bool,
    pub command_preview: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentUninstallPlan {
    pub agent_id: String,
    pub agent_name: String,
    pub running: bool,
    pub protected: bool,
    pub protected_reason: Option<String>,
    pub program_items: Vec<UninstallActionItem>,
    pub config_items: Vec<UninstallActionItem>,
    pub total_program_bytes: u64,
    pub total_config_bytes: u64,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentUninstallResult {
    pub agent_id: String,
    pub agent_name: String,
    pub dry_run: bool,
    pub remove_config: bool,
    pub removed: Vec<String>,
    pub failed: Vec<String>,
    pub trash_paths: Vec<String>,
    pub freed_bytes: u64,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectedAgent {
    pub id: String,
    pub name: String,
    /// "cli" | "ide" | "desktop" | "orchestrator" | "extension"
    pub category: String,
    pub installed: bool,
    pub running: bool,
    pub app_or_bin_path: Option<String>,
    pub config_dir: Option<String>,
    pub mcp_config_path: Option<String>,
    pub mcp_count: usize,
    pub skills_count: usize,
    pub rules_count: usize,
    pub memory_sources_count: usize,
    pub hook_supported: bool,
    pub hook_installed: bool,
    pub summary: String,
}

struct AgentSpec {
    id: &'static str,
    name: &'static str,
    category: &'static str,
    app_names: &'static [&'static str],
    cli_bins: &'static [&'static str],
    config_rel_dirs: &'static [&'static str],
    mcp_rel_paths: &'static [&'static str],
    skill_rel_dirs: &'static [&'static str],
    rule_rel_paths: &'static [&'static str],
    memory_rel_paths: &'static [&'static str],
    proc_needles: &'static [&'static str],
    hook_agent_id: Option<&'static str>,
    summary: &'static str,
}

const AGENT_SPECS: &[AgentSpec] = &[
    AgentSpec {
        id: "antigravity",
        name: "Antigravity",
        category: "ide",
        app_names: &["Antigravity.app"],
        cli_bins: &["agy"],
        config_rel_dirs: &[".gemini/config", ".gemini/antigravity", "Library/Application Support/Antigravity"],
        mcp_rel_paths: &[".gemini/config/mcp_config.json", ".gemini/antigravity/mcp_config.json"],
        skill_rel_dirs: &[".gemini/config/skills"],
        rule_rel_paths: &[".gemini/config/rules"],
        memory_rel_paths: &[".gemini/config/projects", ".gemini/antigravity/conversation_summaries.db", ".gemini/antigravity/brain"],
        proc_needles: &["antigravity"],
        hook_agent_id: None,
        summary: "Google Antigravity 代理开发环境（含 Rules / Skills / 项目与会话摘要）",
    },
    AgentSpec {
        id: "claude",
        name: "Claude Code",
        category: "cli",
        app_names: &["Claude Code URL Handler.app"],
        cli_bins: &["claude"],
        config_rel_dirs: &[".claude"],
        mcp_rel_paths: &[".claude.json"],
        skill_rel_dirs: &[".claude/skills"],
        rule_rel_paths: &[".claude/CLAUDE.md"],
        memory_rel_paths: &[".claude/projects", ".claude/CLAUDE.md"],
        proc_needles: &["@anthropic-ai/claude-code"],
        hook_agent_id: Some("claude"),
        summary: "Anthropic 终端编码代理（支持 PreToolUse 主动护栏与项目自动记忆）",
    },
    AgentSpec {
        id: "claude-desktop",
        name: "Claude Desktop",
        category: "desktop",
        app_names: &["Claude.app"],
        cli_bins: &[],
        config_rel_dirs: &["Library/Application Support/Claude"],
        mcp_rel_paths: &["Library/Application Support/Claude/claude_desktop_config.json"],
        skill_rel_dirs: &[],
        rule_rel_paths: &[],
        memory_rel_paths: &[],
        proc_needles: &["claude.app"],
        hook_agent_id: None,
        summary: "Claude 桌面客户端（支持本地 MCP 挂载）",
    },
    AgentSpec {
        id: "codex",
        name: "Codex CLI / App",
        category: "cli",
        app_names: &["Codex.app"],
        cli_bins: &["codex"],
        config_rel_dirs: &[".codex", "Library/Application Support/Codex"],
        mcp_rel_paths: &[".codex/config.toml"],
        skill_rel_dirs: &[".codex/skills"],
        rule_rel_paths: &[".codex/AGENTS.md"],
        memory_rel_paths: &[".codex/memories_1.sqlite", ".codex/sessions", ".codex/AGENTS.md"],
        proc_needles: &["codex"],
        hook_agent_id: Some("codex"),
        summary: "OpenAI Codex 编码代理（含 TOML MCP、会话日志与 SQLite 记忆库）",
    },
    AgentSpec {
        id: "zcode",
        name: "ZCode",
        category: "ide",
        app_names: &["ZCode.app"],
        cli_bins: &["zcode"],
        config_rel_dirs: &[".zcode", "Library/Application Support/ZCode"],
        mcp_rel_paths: &[".zcode/cli/config.json"],
        skill_rel_dirs: &[".zcode/agents", ".zcode/cli/agents"],
        rule_rel_paths: &[".zcode/AGENTS.md"],
        memory_rel_paths: &[".zcode/AGENTS.md", ".zcode/cli/artifacts"],
        proc_needles: &["zcode"],
        hook_agent_id: None,
        summary: "ZCode 编码 IDE 与多代理工作台（含 AGENTS.md 与产出物）",
    },
    AgentSpec {
        id: "opencode",
        name: "OpenCode",
        category: "cli",
        app_names: &["OpenCode.app"],
        cli_bins: &["opencode"],
        config_rel_dirs: &[".config/opencode", "Library/Application Support/ai.opencode.desktop"],
        mcp_rel_paths: &[".config/opencode/opencode.json"],
        skill_rel_dirs: &[".config/opencode/plugins"],
        rule_rel_paths: &[],
        memory_rel_paths: &[".config/opencode/opencode.json"],
        proc_needles: &["opencode"],
        hook_agent_id: None,
        summary: "开源多模型终端与桌面编程代理（含 opencode.json MCP）",
    },
    AgentSpec {
        id: "pi",
        name: "Pi / Oh-My-Pi",
        category: "cli",
        app_names: &[],
        cli_bins: &["pi", "omp"],
        config_rel_dirs: &[".pi/agent", ".omp"],
        mcp_rel_paths: &[".pi/agent/mcp.json"],
        skill_rel_dirs: &[".pi/agent/skills"],
        rule_rel_paths: &[],
        memory_rel_paths: &[".pi/agent/memory", ".pi/agent/sessions"],
        proc_needles: &["oh-my-pi", "/.pi/agent"],
        hook_agent_id: None,
        summary: "Pi / OMP 多代理编码框架（含每日记忆、技能与独立 MCP 配置）",
    },
    AgentSpec {
        id: "cursor",
        name: "Cursor",
        category: "ide",
        app_names: &["Cursor.app"],
        cli_bins: &["cursor"],
        config_rel_dirs: &[".cursor", "Library/Application Support/Cursor"],
        mcp_rel_paths: &[".cursor/mcp.json"],
        skill_rel_dirs: &[".cursor/skills"],
        rule_rel_paths: &[".cursor/rules"],
        memory_rel_paths: &[".cursor/rules"],
        proc_needles: &["cursor.app"],
        hook_agent_id: Some("cursor"),
        summary: "Cursor AI IDE（支持 beforeShellExecution 护栏钩子与 MCP）",
    },
    AgentSpec {
        id: "gemini",
        name: "Gemini CLI",
        category: "cli",
        app_names: &[],
        cli_bins: &["gemini"],
        config_rel_dirs: &[".gemini"],
        mcp_rel_paths: &[".gemini/settings.json"],
        skill_rel_dirs: &[],
        rule_rel_paths: &[".gemini/GEMINI.md"],
        memory_rel_paths: &[".gemini/GEMINI.md"],
        proc_needles: &["gemini-cli"],
        hook_agent_id: Some("gemini"),
        summary: "Google Gemini CLI（支持 BeforeTool 护栏钩子与 GEMINI.md）",
    },
    AgentSpec {
        id: "alma",
        name: "Alma",
        category: "desktop",
        app_names: &["Alma.app"],
        cli_bins: &[],
        config_rel_dirs: &[".alma", ".config/alma", "Library/Application Support/alma"],
        mcp_rel_paths: &[],
        skill_rel_dirs: &[],
        rule_rel_paths: &[],
        memory_rel_paths: &[".alma/activity-records", ".config/alma/tool-overflow"],
        proc_needles: &["alma.app", "/alma"],
        hook_agent_id: None,
        summary: "Alma 桌面 AI 助手（含活动记录与工具缓存）",
    },
    AgentSpec {
        id: "deepseek-harness",
        name: "DeepSeek Harness",
        category: "desktop",
        app_names: &["DeepSeek Harness.app"],
        cli_bins: &["dsh"],
        config_rel_dirs: &[".dsh", "Library/Application Support/@deepseek-ai"],
        mcp_rel_paths: &[],
        skill_rel_dirs: &[".dsh/skills"],
        rule_rel_paths: &[".dsh/prompt-inject.md"],
        memory_rel_paths: &[".dsh/prompt-inject.md", ".dsh/sessions"],
        proc_needles: &["deepseek harness"],
        hook_agent_id: None,
        summary: "DeepSeek Harness 本地代理运行时（含提示词注入规则与会话）",
    },
    AgentSpec {
        id: "t3code",
        name: "T3 Code",
        category: "ide",
        app_names: &["T3 Code (Nightly).app", "T3 Code.app"],
        cli_bins: &["t3"],
        config_rel_dirs: &[".t3", "Library/Application Support/t3code-v2"],
        mcp_rel_paths: &[],
        skill_rel_dirs: &[],
        rule_rel_paths: &[],
        memory_rel_paths: &[".t3/worktrees"],
        proc_needles: &["t3 code", "t3code"],
        hook_agent_id: None,
        summary: "T3 Code 编码工作台（含多 Worktree 代理隔离环境）",
    },
    AgentSpec {
        id: "workbuddy",
        name: "WorkBuddy AI",
        category: "desktop",
        app_names: &["WorkBuddy AI.app"],
        cli_bins: &[],
        config_rel_dirs: &[".workbuddy-ai", ".workbuddy"],
        mcp_rel_paths: &[],
        skill_rel_dirs: &[".workbuddy-ai/connectors/skills"],
        rule_rel_paths: &[],
        memory_rel_paths: &[".workbuddy-ai/connectors/skills"],
        proc_needles: &["workbuddy"],
        hook_agent_id: None,
        summary: "WorkBuddy AI 办公与开发协同代理（含连接器技能库）",
    },
    AgentSpec {
        id: "codebuddy",
        name: "CodeBuddy",
        category: "extension",
        app_names: &[],
        cli_bins: &[],
        config_rel_dirs: &[".codebuddy", "Library/Application Support/CodeBuddyExtension"],
        mcp_rel_paths: &[],
        skill_rel_dirs: &[],
        rule_rel_paths: &[],
        memory_rel_paths: &[],
        proc_needles: &["codebuddy"],
        hook_agent_id: None,
        summary: "腾讯 CodeBuddy 编程助手与编辑器扩展",
    },
    AgentSpec {
        id: "orca",
        name: "Orca",
        category: "orchestrator",
        app_names: &["Orca.app"],
        cli_bins: &["orca"],
        config_rel_dirs: &[".orca"],
        mcp_rel_paths: &[],
        skill_rel_dirs: &[],
        rule_rel_paths: &[".orca/agent-hooks"],
        memory_rel_paths: &[".orca/agent-hooks"],
        proc_needles: &["orca.app"],
        hook_agent_id: None,
        summary: "Orca 多 Agent 编排与钩子控制中心",
    },
    AgentSpec {
        id: "openmausbot",
        name: "OpenMausBot",
        category: "orchestrator",
        app_names: &["OpenMausBot.app"],
        cli_bins: &[],
        config_rel_dirs: &[".openmausbot"],
        mcp_rel_paths: &[],
        skill_rel_dirs: &[],
        rule_rel_paths: &[],
        memory_rel_paths: &[".openmausbot/brief.json", ".openmausbot/sessions.json"],
        proc_needles: &["openmausbot"],
        hook_agent_id: None,
        summary: "OpenMausBot 自主代理与常驻任务机器人（含简报与会话库）",
    },
    AgentSpec {
        id: "magpie",
        name: "Magpie / Busy Magpie",
        category: "orchestrator",
        app_names: &["magpie.app", "Busy Magpie.app"],
        cli_bins: &[],
        config_rel_dirs: &[".config/magpie"],
        mcp_rel_paths: &[],
        skill_rel_dirs: &[".config/magpie/plugins"],
        rule_rel_paths: &[],
        memory_rel_paths: &[".config/magpie/distill.json.run"],
        proc_needles: &["magpie"],
        hook_agent_id: None,
        summary: "Magpie 多代理调度与插件中枢",
    },
    AgentSpec {
        id: "copilot",
        name: "GitHub Copilot",
        category: "cli",
        app_names: &[],
        cli_bins: &["copilot"],
        config_rel_dirs: &[".copilot"],
        mcp_rel_paths: &[".copilot/mcp-config.json"],
        skill_rel_dirs: &[],
        rule_rel_paths: &[],
        memory_rel_paths: &[],
        proc_needles: &["copilot"],
        hook_agent_id: None,
        summary: "GitHub Copilot 编程代理与独立 MCP 配置",
    },
    AgentSpec {
        id: "cc-switch",
        name: "CC Switch",
        category: "orchestrator",
        app_names: &["CC Switch.app"],
        cli_bins: &[],
        config_rel_dirs: &[".cc-switch"],
        mcp_rel_paths: &[],
        skill_rel_dirs: &[],
        rule_rel_paths: &[],
        memory_rel_paths: &[],
        proc_needles: &["cc switch", "cc-switch"],
        hook_agent_id: None,
        summary: "Claude / Codex 多中转配置切换管理工具",
    },
    AgentSpec {
        id: "chatgpt",
        name: "ChatGPT Desktop",
        category: "desktop",
        app_names: &["ChatGPT.app"],
        cli_bins: &[],
        config_rel_dirs: &["Library/Application Support/OpenAI"],
        mcp_rel_paths: &[],
        skill_rel_dirs: &[],
        rule_rel_paths: &[],
        memory_rel_paths: &[],
        proc_needles: &["chatgpt.app"],
        hook_agent_id: None,
        summary: "OpenAI ChatGPT 桌面端",
    },
    AgentSpec {
        id: "cindy",
        name: "Cindy",
        category: "desktop",
        app_names: &["Cindy.app"],
        cli_bins: &[],
        config_rel_dirs: &[".cindy"],
        mcp_rel_paths: &[],
        skill_rel_dirs: &[],
        rule_rel_paths: &[],
        memory_rel_paths: &[],
        proc_needles: &["cindy.app"],
        hook_agent_id: None,
        summary: "Cindy AI 桌面工作助手",
    },
    AgentSpec {
        id: "cue",
        name: "Cue",
        category: "desktop",
        app_names: &["Cue.app"],
        cli_bins: &[],
        config_rel_dirs: &[".cue-dsh"],
        mcp_rel_paths: &[],
        skill_rel_dirs: &[],
        rule_rel_paths: &[],
        memory_rel_paths: &[],
        proc_needles: &["cue.app"],
        hook_agent_id: None,
        summary: "Cue 智能协同桌面应用",
    },
    AgentSpec {
        id: "windsurf",
        name: "Windsurf",
        category: "ide",
        app_names: &["Windsurf.app"],
        cli_bins: &["windsurf"],
        config_rel_dirs: &[".codeium/windsurf"],
        mcp_rel_paths: &[".codeium/windsurf/mcp_config.json"],
        skill_rel_dirs: &[],
        rule_rel_paths: &[],
        memory_rel_paths: &[".codeium/windsurf/memories"],
        proc_needles: &["windsurf"],
        hook_agent_id: None,
        summary: "Windsurf Cascade AI IDE",
    },
    AgentSpec {
        id: "trae",
        name: "Trae",
        category: "ide",
        app_names: &["Trae.app"],
        cli_bins: &["trae"],
        config_rel_dirs: &[".trae", "Library/Application Support/Trae"],
        mcp_rel_paths: &[".trae/mcp.json"],
        skill_rel_dirs: &[],
        rule_rel_paths: &[".trae/rules"],
        memory_rel_paths: &[".trae/rules"],
        proc_needles: &["trae.app"],
        hook_agent_id: None,
        summary: "Trae AI 编程 IDE",
    },
    AgentSpec {
        id: "aider",
        name: "Aider",
        category: "cli",
        app_names: &[],
        cli_bins: &["aider"],
        config_rel_dirs: &[".aider"],
        mcp_rel_paths: &[],
        skill_rel_dirs: &[],
        rule_rel_paths: &[".aider.conf.yml"],
        memory_rel_paths: &[],
        proc_needles: &["aider"],
        hook_agent_id: None,
        summary: "Aider Git 结对编程 CLI 代理",
    },
    AgentSpec {
        id: "zed",
        name: "Zed",
        category: "ide",
        app_names: &["Zed.app"],
        cli_bins: &["zed"],
        config_rel_dirs: &[".config/zed"],
        mcp_rel_paths: &[],
        skill_rel_dirs: &[],
        rule_rel_paths: &[],
        memory_rel_paths: &[],
        proc_needles: &["zed.app"],
        hook_agent_id: None,
        summary: "Zed 高性能编辑器与内置 Agent Panel",
    },
    AgentSpec {
        id: "shared-agents",
        name: "通用 Agent 技能池 (~/.agents)",
        category: "orchestrator",
        app_names: &[],
        cli_bins: &[],
        config_rel_dirs: &[".agents"],
        mcp_rel_paths: &[],
        skill_rel_dirs: &[".agents/skills"],
        rule_rel_paths: &[],
        memory_rel_paths: &[".agents/skills"],
        proc_needles: &[],
        hook_agent_id: None,
        summary: "跨 Agent 共享技能标准目录（~/.agents/skills）",
    },
];

/// Discover all installed AI agents, desktop clients, CLIs, and orchestrators on this Mac.
pub fn discover_local_agents() -> Vec<DetectedAgent> {
    let mcp_servers = mcp::list_mcp_servers();
    let hooks = guard::list_agent_hooks();
    discover_local_agents_with(&mcp_servers, &hooks)
}

/// Fast variant reusing already-collected MCP servers & hook states to avoid duplicate disk/network probes.
pub fn discover_local_agents_with(
    mcp_servers: &[mcp::ManagedMcpServer],
    hooks: &[guard::AgentHookInfo],
) -> Vec<DetectedAgent> {
    let home = match dirs::home_dir() {
        Some(h) => h,
        None => return vec![],
    };

    let running_procs = collect_running_processes();

    let mut agents = Vec::new();

    for spec in AGENT_SPECS {
        let app_path = find_app_bundle(&home, spec.app_names);
        let bin_path = find_cli_binary(&home, spec.cli_bins);
        let config_dir = spec
            .config_rel_dirs
            .iter()
            .map(|r| home.join(r))
            .find(|p| p.exists());
        let mcp_path = spec
            .mcp_rel_paths
            .iter()
            .map(|r| home.join(r))
            .find(|p| p.exists());

        // Special guard for gemini-cli: ~/.gemini is also used by Antigravity,
        // so only count Gemini CLI as installed if `gemini` binary or `~/.gemini/settings.json` exists.
        let installed = if spec.id == "gemini" {
            bin_path.is_some() || home.join(".gemini").join("settings.json").exists()
        } else {
            app_path.is_some() || bin_path.is_some() || config_dir.is_some() || mcp_path.is_some()
        };

        if !installed {
            continue;
        }

        let running = is_agent_running(spec, &running_procs);

        let mcp_count = mcp_servers
            .iter()
            .filter(|s| s.source_id == spec.id)
            .count();

        let skills_count = count_entries_in_dirs(&home, spec.skill_rel_dirs);
        let rules_count = count_rules_in_paths(&home, spec.rule_rel_paths);
        let memory_sources_count = spec
            .memory_rel_paths
            .iter()
            .map(|r| home.join(r))
            .filter(|p| p.exists())
            .count();

        let (hook_supported, hook_installed) = match spec.hook_agent_id {
            Some(hid) => {
                let hi = hooks
                    .iter()
                    .find(|h| h.agent_id == hid)
                    .map(|h| h.installed)
                    .unwrap_or(false);
                (true, hi)
            }
            None => (false, false),
        };

        agents.push(DetectedAgent {
            id: spec.id.into(),
            name: spec.name.into(),
            category: spec.category.into(),
            installed: true,
            running,
            app_or_bin_path: app_path.or(bin_path).map(|p| p.display().to_string()),
            config_dir: config_dir.map(|p| display_tilde(&p, &home)),
            mcp_config_path: mcp_path.map(|p| display_tilde(&p, &home)),
            mcp_count,
            skills_count,
            rules_count,
            memory_sources_count,
            hook_supported,
            hook_installed,
            summary: spec.summary.into(),
        });
    }

    // Sort: running first, then those with hooks/MCP/skills, then alphabetical
    agents.sort_by(|a, b| {
        b.running
            .cmp(&a.running)
            .then((b.mcp_count + b.skills_count + b.memory_sources_count).cmp(&(a.mcp_count + a.skills_count + a.memory_sources_count)))
            .then(a.name.cmp(&b.name))
    });

    agents
}

fn find_app_bundle(home: &Path, names: &[&str]) -> Option<PathBuf> {
    let home_apps = home.join("Applications");
    for name in names {
        let sys = PathBuf::from("/Applications").join(name);
        if sys.exists() {
            return Some(sys);
        }
        let user = home_apps.join(name);
        if user.exists() {
            return Some(user);
        }
    }
    None
}

fn is_protected_system_path(path: &Path) -> bool {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    let trimmed = lower.trim_end_matches('/');
    matches!(
        trimmed,
        "" | "/system"
            | "/usr"
            | "/usr/bin"
            | "/usr/sbin"
            | "/usr/libexec"
            | "/bin"
            | "/sbin"
            | "/library/apple"
    ) || lower.starts_with("/system/")
        || lower.starts_with("/usr/bin/")
        || lower.starts_with("/usr/sbin/")
        || lower.starts_with("/usr/libexec/")
        || lower.starts_with("/bin/")
        || lower.starts_with("/sbin/")
        || lower.starts_with("/library/apple/")
}

fn default_cli_search_dirs(home: &Path) -> Vec<PathBuf> {
    let mut search_dirs: Vec<PathBuf> = vec![
        home.join(".local/bin"),
        home.join(".t3/bin"),
        home.join(".bun/bin"),
        home.join(".volta/bin"),
        home.join(".cargo/bin"),
        home.join("Library/pnpm"),
        PathBuf::from("/opt/homebrew/bin"),
        PathBuf::from("/usr/local/bin"),
    ];

    // Also include NVM Node versions (newest first) so GUI Tauri launches find nvm-installed CLIs
    let nvm_root = home.join(".nvm/versions/node");
    if let Ok(rd) = fs::read_dir(&nvm_root) {
        let mut versions: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path().join("bin"))
            .filter(|p| p.is_dir())
            .collect();
        versions.sort();
        versions.reverse();
        search_dirs.extend(versions);
    }

    if let Ok(path_var) = std::env::var("PATH") {
        for p in std::env::split_paths(&path_var) {
            if !p.is_absolute()
                || p.components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
                || is_protected_system_path(&p)
            {
                continue;
            }
            if !search_dirs.contains(&p) {
                search_dirs.push(p);
            }
        }
    }
    search_dirs
}

fn find_cli_binary(home: &Path, bins: &[&str]) -> Option<PathBuf> {
    let search_dirs = default_cli_search_dirs(home);
    for bin in bins {
        for d in &search_dirs {
            let cand = d.join(bin);
            if let Ok(meta) = fs::symlink_metadata(&cand) {
                if is_cli_binary_entry(&cand, &meta) {
                    return Some(cand);
                }
            }
        }
    }
    None
}

fn find_all_app_bundles_in(app_dirs: &[PathBuf], names: &[&str]) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for name in names {
        for dir in app_dirs {
            let cand = dir.join(name);
            if cand.exists() && !found.contains(&cand) {
                found.push(cand);
            }
        }
    }
    found
}

fn is_cli_binary_entry(path: &Path, meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return match fs::metadata(path) {
            Ok(target) => target.is_file(),
            Err(_) => true,
        };
    }
    if !meta.file_type().is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn find_all_cli_binaries_in(search_dirs: &[PathBuf], bins: &[&str]) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut seen = HashSet::new();
    for bin in bins {
        for d in search_dirs {
            let cand = d.join(bin);
            if let Ok(meta) = fs::symlink_metadata(&cand) {
                if is_cli_binary_entry(&cand, &meta) && seen.insert(cand.clone()) {
                    found.push(cand);
                }
            }
        }
    }
    found
}

struct AgentUninstallSpec {
    protected_reason: Option<&'static str>,
    extra_program_rel_paths: &'static [&'static str],
    exclusive_config_rel_paths: &'static [&'static str],
}

fn uninstall_spec_for(agent_id: &str) -> AgentUninstallSpec {
    match agent_id {
        "shared-agents" => AgentUninstallSpec {
            protected_reason: Some(
                "「~/.agents」为跨 Agent 共享技能池，不可整目录卸载；请前往「规则与技能」页签逐条卸载单个技能。",
            ),
            extra_program_rel_paths: &[],
            exclusive_config_rel_paths: &[],
        },
        // CRITICAL: ~/.gemini is shared with Antigravity; Gemini CLI may ONLY touch its own files!
        "gemini" => AgentUninstallSpec {
            protected_reason: None,
            extra_program_rel_paths: &[],
            exclusive_config_rel_paths: &[
                ".gemini/settings.json",
                ".gemini/GEMINI.md",
                ".gemini/oauth_creds.json",
            ],
        },
        "antigravity" => AgentUninstallSpec {
            protected_reason: None,
            extra_program_rel_paths: &[],
            exclusive_config_rel_paths: &[
                ".gemini/config",
                ".gemini/antigravity",
                "Library/Application Support/Antigravity",
            ],
        },
        "claude" => AgentUninstallSpec {
            protected_reason: None,
            extra_program_rel_paths: &[".local/share/claude"],
            exclusive_config_rel_paths: &[".claude", ".claude.json"],
        },
        "t3code" => AgentUninstallSpec {
            protected_reason: None,
            extra_program_rel_paths: &[".t3/bin"],
            exclusive_config_rel_paths: &[".t3", "Library/Application Support/t3code-v2"],
        },
        "aider" => AgentUninstallSpec {
            protected_reason: None,
            extra_program_rel_paths: &[],
            exclusive_config_rel_paths: &[".aider", ".aider.conf.yml"],
        },
        other => {
            let cfg_dirs = AGENT_SPECS
                .iter()
                .find(|s| s.id == other)
                .map(|s| s.config_rel_dirs)
                .unwrap_or(&[]);
            AgentUninstallSpec {
                protected_reason: None,
                extra_program_rel_paths: &[],
                exclusive_config_rel_paths: cfg_dirs,
            }
        }
    }
}

fn is_valid_npm_package_name(pkg: &str) -> bool {
    if pkg.is_empty() || pkg.len() > 214 || pkg.contains("..") {
        return false;
    }
    let valid_part = |s: &str| {
        !s.is_empty()
            && !s.starts_with('-')
            && !s.starts_with('.')
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    if let Some(rest) = pkg.strip_prefix('@') {
        let Some((scope, name)) = rest.split_once('/') else {
            return false;
        };
        !name.contains('/') && valid_part(scope) && valid_part(name)
    } else {
        !pkg.contains('/') && valid_part(pkg)
    }
}

fn is_valid_brew_formula(formula: &str) -> bool {
    !formula.is_empty()
        && formula.len() <= 128
        && !formula.starts_with('-')
        && !formula.starts_with('.')
        && !formula.contains("..")
        && formula
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@' | b'+'))
}

fn strip_prefix_platform(path: &Path, base: &Path) -> Option<PathBuf> {
    if let Ok(rel) = path.strip_prefix(base) {
        return Some(rel.to_path_buf());
    }
    if cfg!(target_os = "macos") {
        let p_comps: Vec<String> = path
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect();
        let b_comps: Vec<String> = base
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect();
        if p_comps.len() >= b_comps.len()
            && p_comps
                .iter()
                .zip(b_comps.iter())
                .all(|(a, b)| a.eq_ignore_ascii_case(b))
        {
            let mut rel = PathBuf::new();
            for c in &p_comps[b_comps.len()..] {
                rel.push(c);
            }
            return Some(rel);
        }
    }
    None
}

fn has_no_symlink_components_under(base: &Path, rel: &Path) -> bool {
    let mut cur = base.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                return false;
            }
        }
    }
    true
}

fn is_trusted_npm_prefix(prefix: &Path, home: &Path) -> bool {
    let s = prefix.to_string_lossy();
    if matches!(s.as_ref(), "/opt/homebrew" | "/usr/local") {
        return true;
    }
    let canon_home = fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    let (base_root, rel) = if let Some(r) = strip_prefix_platform(prefix, &canon_home) {
        (canon_home.as_path(), r)
    } else if let Some(r) = strip_prefix_platform(prefix, home) {
        (home, r)
    } else {
        return false;
    };

    let rel_comps: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    let valid_ver = |v: &str| !v.is_empty() && v != "." && v != "..";

    let layout_ok = match rel_comps.iter().map(|s| s.as_str()).collect::<Vec<_>>().as_slice() {
        [".npm-global"] | [".pnpm-global"] => true,
        [".nvm", "versions", "node", ver] => valid_ver(ver),
        [".asdf", "installs", "nodejs", ver] => valid_ver(ver),
        [".nodenv", "versions", ver] => valid_ver(ver),
        [".volta", "tools", rest @ ..] => !rest.is_empty() && rest.iter().all(|s| valid_ver(s)),
        [".fnm", "node-versions", ver, "installation"] => valid_ver(ver),
        [".local", "share", "fnm", "node-versions", ver, "installation"] => valid_ver(ver),
        ["Library", "Application Support", "fnm", "node-versions", ver, "installation"] => {
            valid_ver(ver)
        }
        _ => false,
    };

    layout_ok && has_no_symlink_components_under(base_root, &rel)
}

fn extract_npm_package_from_path(real_path: &Path, home: &Path) -> Option<(PathBuf, String)> {
    let comps: Vec<String> = real_path
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    // Match the outermost `node_modules` so nested transitive dependencies cannot spoof the prefix/package.
    let nm_idx = comps.iter().position(|c| c == "node_modules")?;
    let pkg = if comps.get(nm_idx + 1)?.starts_with('@') {
        format!("{}/{}", comps.get(nm_idx + 1)?, comps.get(nm_idx + 2)?)
    } else {
        comps.get(nm_idx + 1)?.clone()
    };
    if !is_valid_npm_package_name(&pkg) {
        return None;
    }
    let mut raw_prefix = PathBuf::new();
    for c in &comps[..nm_idx] {
        raw_prefix.push(c);
    }
    let prefix = if raw_prefix.file_name().is_some_and(|n| n == "lib") {
        raw_prefix.parent()?.to_path_buf()
    } else {
        raw_prefix
    };
    if !is_trusted_npm_prefix(&prefix, home) {
        return None;
    }
    let bin_npm = prefix.join("bin").join("npm");
    Some((bin_npm, pkg))
}

fn extract_brew_formula_from_path(real_path: &Path) -> Option<String> {
    let s = real_path.to_string_lossy();
    let rest = s
        .strip_prefix("/opt/homebrew/Cellar/")
        .or_else(|| s.strip_prefix("/usr/local/Cellar/"))
        .or_else(|| s.strip_prefix("/home/linuxbrew/.linuxbrew/Cellar/"))?;
    let formula = rest.split('/').next()?;
    if !is_valid_brew_formula(formula) {
        return None;
    }
    Some(formula.to_string())
}

fn paths_equal_platform(a: &Path, b: &Path) -> bool {
    if cfg!(target_os = "macos") {
        a.to_string_lossy().eq_ignore_ascii_case(&b.to_string_lossy())
    } else {
        a == b
    }
}

fn assert_safe_agent_target(path: &Path, home: &Path) -> Result<()> {
    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(CageError::SafetyBlocked(
            "安全拦截：路径必须为绝对路径且不得包含上级目录引用 (..)".into(),
        ));
    }
    if is_protected_system_path(path) {
        return Err(CageError::SafetyBlocked(format!(
            "安全拦截：禁止触碰系统目录 {}",
            path.display()
        )));
    }
    let canon_home = fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    let mut forbidden: Vec<PathBuf> = vec![
        PathBuf::from("/"),
        PathBuf::from("/Applications"),
        PathBuf::from("/System"),
        PathBuf::from("/usr"),
        PathBuf::from("/usr/local"),
        PathBuf::from("/usr/local/bin"),
        PathBuf::from("/opt"),
        PathBuf::from("/opt/homebrew"),
        PathBuf::from("/opt/homebrew/bin"),
    ];
    for base in [home, canon_home.as_path()] {
        forbidden.extend([
            base.to_path_buf(),
            base.join("Applications"),
            base.join("Library"),
            base.join("Library/Application Support"),
            base.join("Library/Caches"),
            base.join(".config"),
            base.join(".local"),
            base.join(".local/bin"),
            base.join(".local/share"),
            base.join(".gemini"),
            base.join(".agents"),
            base.join(".agents/skills"),
        ]);
    }
    if forbidden.iter().any(|f| paths_equal_platform(f, path)) {
        return Err(CageError::SafetyBlocked(format!(
            "安全拦截：禁止卸载系统或共享根目录 {}",
            path.display()
        )));
    }

    // Reject symlinked ancestor directories for both $HOME (case-insensitive on macOS)
    // and non-$HOME targets (allowing only macOS top-level OS symlinks /tmp, /var, /etc).
    let (walk_base, walk_rel, allow_os_root_links) =
        if let Some(rel) = strip_prefix_platform(path, home) {
            (home.to_path_buf(), rel, false)
        } else if let Some(rel) = strip_prefix_platform(path, &canon_home) {
            (canon_home.clone(), rel, false)
        } else {
            (
                PathBuf::from("/"),
                path.strip_prefix("/").unwrap_or(path).to_path_buf(),
                cfg!(target_os = "macos"),
            )
        };
    let comps: Vec<_> = walk_rel.components().collect();
    if comps.len() > 1 {
        let mut cur = walk_base;
        for (idx, comp) in comps[..comps.len() - 1].iter().enumerate() {
            cur.push(comp);
            if allow_os_root_links && idx == 0 {
                let s = cur.to_string_lossy();
                if s.eq_ignore_ascii_case("/tmp")
                    || s.eq_ignore_ascii_case("/var")
                    || s.eq_ignore_ascii_case("/etc")
                {
                    continue;
                }
            }
            if let Ok(meta) = fs::symlink_metadata(&cur) {
                if meta.file_type().is_symlink() {
                    return Err(CageError::SafetyBlocked(format!(
                        "安全拦截：目标路径父目录为符号链接 {}",
                        cur.display()
                    )));
                }
            }
        }
    }

    // Also check canonicalized target (when it is not itself a symlink) against system & forbidden roots.
    let is_leaf_symlink = fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false);
    if !is_leaf_symlink {
        if let Ok(canon) = fs::canonicalize(path) {
            if is_protected_system_path(&canon)
                || forbidden.iter().any(|f| paths_equal_platform(f, &canon))
            {
                return Err(CageError::SafetyBlocked(format!(
                    "安全拦截：规范路径命中系统或共享受保护根目录 {}",
                    canon.display()
                )));
            }
        }
    }
    Ok(())
}

/// Build a transparent, read-only uninstall plan for a local Agent showing exact `.app` bundles,
/// CLI binaries / npm / brew packages, guard hooks, and optional exclusive config/memory directories.
pub fn build_agent_uninstall_plan(agent_id: &str) -> Result<AgentUninstallPlan> {
    let home = dirs::home_dir()
        .ok_or_else(|| CageError::NotFound("无法获取用户主目录".into()))?;
    let spec = AGENT_SPECS
        .iter()
        .find(|s| s.id == agent_id)
        .ok_or_else(|| CageError::NotFound(format!("未知的 Agent ID：{agent_id}")))?;
    let running_procs = collect_running_processes();
    let running = is_agent_running(spec, &running_procs);
    let app_dirs = vec![PathBuf::from("/Applications"), home.join("Applications")];
    let cli_dirs = default_cli_search_dirs(&home);
    let hooks = guard::list_agent_hooks();
    let hook_installed = spec
        .hook_agent_id
        .and_then(|hid| hooks.iter().find(|h| h.agent_id == hid).map(|h| h.installed))
        .unwrap_or(false);

    build_agent_uninstall_plan_in(spec, &home, &app_dirs, &cli_dirs, running, hook_installed)
}

fn build_agent_uninstall_plan_in(
    spec: &AgentSpec,
    home: &Path,
    app_dirs: &[PathBuf],
    cli_dirs: &[PathBuf],
    running: bool,
    hook_installed: bool,
) -> Result<AgentUninstallPlan> {
    let u_spec = uninstall_spec_for(spec.id);
    let protected = u_spec.protected_reason.is_some();
    let mut program_items = Vec::new();
    let mut config_items = Vec::new();
    let mut warnings = Vec::new();

    if let Some(reason) = u_spec.protected_reason {
        warnings.push(reason.to_string());
    }
    if running {
        warnings.push(format!(
            "检测到 {} 正在运行，请先彻底退出应用/进程后再执行卸载。",
            spec.name
        ));
    }

    if !protected {
        // 1. Guard hook cleanup
        if hook_installed {
            if let Some(hid) = spec.hook_agent_id {
                program_items.push(UninstallActionItem {
                    kind: "guard_hook".into(),
                    label: format!("移除 Cage 主动护栏钩子 ({hid})"),
                    path: spec
                        .mcp_rel_paths
                        .first()
                        .map(|r| format!("~/{r}"))
                        .unwrap_or_else(|| hid.to_string()),
                    size_bytes: 0,
                    is_program: true,
                    is_symlink: false,
                    command_preview: None,
                });
            }
        }

        // 2. macOS .app bundles
        for app in find_all_app_bundles_in(app_dirs, spec.app_names) {
            let sz = mcp::path_size_bytes(&app);
            program_items.push(UninstallActionItem {
                kind: "app_bundle".into(),
                label: app
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| spec.name.into()),
                path: app.display().to_string(),
                size_bytes: sz,
                is_program: true,
                is_symlink: false,
                command_preview: None,
            });
        }

        // 3. CLI binaries (detect npm global / Homebrew Cellar / symlink / standalone binary)
        let mut seen_pkgs = HashSet::new();
        for bin in find_all_cli_binaries_in(cli_dirs, spec.cli_bins) {
            let sym_meta = match fs::symlink_metadata(&bin) {
                Ok(m) => m,
                Err(_) => continue,
            };
            let is_symlink = sym_meta.file_type().is_symlink();
            let resolved = fs::canonicalize(&bin).unwrap_or_else(|_| bin.clone());

            if let Some((_, pkg)) = extract_npm_package_from_path(&resolved, home) {
                if seen_pkgs.insert(format!("npm:{pkg}")) {
                    program_items.push(UninstallActionItem {
                        kind: "npm_package".into(),
                        label: format!("npm 全局包 {pkg}"),
                        path: bin.display().to_string(),
                        size_bytes: 0,
                        is_program: true,
                        is_symlink,
                        command_preview: Some(format!("npm uninstall -g {pkg}")),
                    });
                }
            } else if let Some(formula) = extract_brew_formula_from_path(&resolved) {
                if seen_pkgs.insert(format!("brew:{formula}")) {
                    program_items.push(UninstallActionItem {
                        kind: "brew_package".into(),
                        label: format!("Homebrew 公式 {formula}"),
                        path: bin.display().to_string(),
                        size_bytes: 0,
                        is_program: true,
                        is_symlink,
                        command_preview: Some(format!("brew uninstall {formula}")),
                    });
                }
            } else {
                let sz = if is_symlink {
                    sym_meta.len()
                } else {
                    mcp::path_size_bytes(&bin)
                };
                program_items.push(UninstallActionItem {
                    kind: "cli_binary".into(),
                    label: if is_symlink {
                        format!(
                            "CLI 软链接 ({})",
                            bin.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default()
                        )
                    } else {
                        format!(
                            "CLI 可执行程序 ({})",
                            bin.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default()
                        )
                    },
                    path: bin.display().to_string(),
                    size_bytes: sz,
                    is_program: true,
                    is_symlink,
                    command_preview: None,
                });
            }
        }

        // 4. Extra program version stores (e.g. ~/.local/share/claude, ~/.t3/bin)
        for rel in u_spec.extra_program_rel_paths {
            let p = home.join(rel);
            if let Ok(meta) = fs::symlink_metadata(&p) {
                let is_sym = meta.file_type().is_symlink();
                let sz = if is_sym { 0 } else { mcp::path_size_bytes(&p) };
                // Drop child CLI entries already covered by this parent directory (e.g. ~/.t3/bin/t3 under ~/.t3/bin).
                if !is_sym && p.is_dir() {
                    program_items.retain(|it| {
                        it.kind != "cli_binary"
                            || strip_prefix_platform(Path::new(&it.path), &p).is_none()
                    });
                }
                program_items.push(UninstallActionItem {
                    kind: "cli_binary".into(),
                    label: format!("运行时版本目录 (~/{rel})"),
                    path: p.display().to_string(),
                    size_bytes: sz,
                    is_program: true,
                    is_symlink: is_sym,
                    command_preview: None,
                });
            }
        }

        // 5. Optional exclusive config / memory / cache directories (only removed when remove_config=true)
        for rel in u_spec.exclusive_config_rel_paths {
            let p = home.join(rel);
            if let Ok(sym_meta) = fs::symlink_metadata(&p) {
                let is_sym = sym_meta.file_type().is_symlink();
                let is_dir = p.is_dir() && !is_sym;
                let sz = if is_sym { sym_meta.len() } else { mcp::path_size_bytes(&p) };
                config_items.push(UninstallActionItem {
                    kind: if is_dir { "config_dir" } else { "config_file" }.into(),
                    label: format!("~/{rel}"),
                    path: p.display().to_string(),
                    size_bytes: sz,
                    is_program: false,
                    is_symlink: is_sym,
                    command_preview: None,
                });
            }
        }
    }

    let total_program_bytes: u64 = program_items.iter().map(|i| i.size_bytes).sum();
    let total_config_bytes: u64 = config_items.iter().map(|i| i.size_bytes).sum();

    if !protected && program_items.is_empty() && !config_items.is_empty() {
        warnings.push(
            "未检测到独立 .app 或 CLI 程序（可能已移除或为编辑器扩展），如需清除残留请勾选「同时清理配置与记忆目录」。"
                .into(),
        );
    }

    Ok(AgentUninstallPlan {
        agent_id: spec.id.into(),
        agent_name: spec.name.into(),
        running,
        protected,
        protected_reason: u_spec.protected_reason.map(|s| s.to_string()),
        program_items,
        config_items,
        total_program_bytes,
        total_config_bytes,
        warnings,
    })
}

/// Safely uninstall a local AI Agent (app bundle + CLI binary/package, and optionally its exclusive config dirs).
/// Rejects protected or running agents; moves files/apps to `~/.config/cage/trash/agents/` for full recoverability.
pub fn uninstall_agent(
    agent_id: &str,
    remove_config: bool,
    dry_run: bool,
) -> Result<AgentUninstallResult> {
    let home = dirs::home_dir()
        .ok_or_else(|| CageError::NotFound("无法获取用户主目录".into()))?;
    let plan = build_agent_uninstall_plan(agent_id)?;
    execute_agent_uninstall_in(&plan, &home, remove_config, dry_run)
}

fn execute_agent_uninstall_in(
    plan: &AgentUninstallPlan,
    home: &Path,
    remove_config: bool,
    dry_run: bool,
) -> Result<AgentUninstallResult> {
    if plan.protected {
        return Err(CageError::SafetyBlocked(
            plan.protected_reason
                .clone()
                .unwrap_or_else(|| format!("{} 受保护，不可卸载", plan.agent_name)),
        ));
    }

    let mut targets: Vec<&UninstallActionItem> = plan.program_items.iter().collect();
    if remove_config {
        targets.extend(plan.config_items.iter());
    }

    // Deduplicate filesystem targets whose strict ancestor directory is also scheduled for removal
    // (e.g. ~/.t3/bin when ~/.t3 is also being removed), avoiding double accounting and fragmented trash moves.
    let dir_ancestors: Vec<PathBuf> = targets
        .iter()
        .filter(|it| {
            !matches!(it.kind.as_str(), "guard_hook" | "npm_package" | "brew_package")
                && !it.is_symlink
        })
        .map(|it| PathBuf::from(&it.path))
        .collect();
    targets.retain(|it| {
        if matches!(it.kind.as_str(), "guard_hook" | "npm_package" | "brew_package") {
            return true;
        }
        let p = Path::new(&it.path);
        !dir_ancestors.iter().any(|anc| {
            !paths_equal_platform(anc, p)
                && strip_prefix_platform(p, anc)
                    .is_some_and(|rel| rel.components().next().is_some())
        })
    });

    if targets.is_empty() {
        return Err(CageError::NotFound(format!(
            "{} 当前没有可卸载的目标项（如需清理残留配置目录，请开启「同时清理配置与记忆目录」）。",
            plan.agent_name
        )));
    }

    if plan.running && !dry_run {
        return Err(CageError::SafetyBlocked(format!(
            "检测到 {} 正在运行，请先退出后再执行卸载，避免文件损坏或卸载不完整。",
            plan.agent_name
        )));
    }

    if dry_run {
        let total_bytes: u64 = targets.iter().map(|t| t.size_bytes).sum();
        let summary_items: Vec<String> = targets
            .iter()
            .map(|t| t.command_preview.clone().unwrap_or_else(|| t.label.clone()))
            .collect();
        return Ok(AgentUninstallResult {
            agent_id: plan.agent_id.clone(),
            agent_name: plan.agent_name.clone(),
            dry_run: true,
            remove_config,
            removed: summary_items.clone(),
            failed: vec![],
            trash_paths: vec![],
            freed_bytes: total_bytes,
            message: format!(
                "演练预览：将为「{}」处理 {} 项（{}）。文件与程序均移入 ~/.config/cage/trash/agents/ 可恢复。",
                plan.agent_name,
                targets.len(),
                summary_items.join("、")
            ),
        });
    }

    let mut removed = Vec::new();
    let mut failed = Vec::new();
    let mut trash_paths = Vec::new();
    let mut freed_bytes = 0u64;

    for item in targets {
        match item.kind.as_str() {
            "guard_hook" => {
                if let Some(spec) = AGENT_SPECS.iter().find(|s| s.id == plan.agent_id) {
                    if let Some(hid) = spec.hook_agent_id {
                        match guard::uninstall_agent_hook(hid, false) {
                            Ok(_) => removed.push(item.label.clone()),
                            Err(e) => failed.push(format!("{}: {e}", item.label)),
                        }
                    }
                }
            }
            "npm_package" => {
                let bin_path = PathBuf::from(&item.path);
                let resolved = fs::canonicalize(&bin_path).unwrap_or_else(|_| bin_path.clone());
                if let Some((npm_bin, pkg)) = extract_npm_package_from_path(&resolved, home) {
                    let cmd_bin = if npm_bin.is_file() {
                        npm_bin
                    } else if Path::new("/opt/homebrew/bin/npm").is_file() {
                        PathBuf::from("/opt/homebrew/bin/npm")
                    } else if Path::new("/usr/local/bin/npm").is_file() {
                        PathBuf::from("/usr/local/bin/npm")
                    } else {
                        PathBuf::from("npm")
                    };
                    let mut cmd = Command::new(&cmd_bin);
                    cmd.args(["uninstall", "-g", "--", &pkg]);
                    if let Some(bin_dir) = cmd_bin.parent() {
                        let existing_path = std::env::var_os("PATH").unwrap_or_default();
                        let mut paths = vec![bin_dir.to_path_buf()];
                        paths.extend(std::env::split_paths(&existing_path));
                        if let Ok(joined) = std::env::join_paths(paths) {
                            cmd.env("PATH", joined);
                        }
                    }
                    let ok = cmd.status().map(|s| s.success()).unwrap_or(false);
                    if ok {
                        removed.push(format!("npm uninstall -g {pkg}"));
                    } else {
                        failed.push(format!("执行 npm uninstall -g {pkg} 失败"));
                    }
                } else {
                    failed.push(format!("安全拦截：无法解析受信任的 npm 包 {}", item.path));
                }
            }
            "brew_package" => {
                let bin_path = PathBuf::from(&item.path);
                let resolved = fs::canonicalize(&bin_path).unwrap_or_else(|_| bin_path.clone());
                if let Some(formula) = extract_brew_formula_from_path(&resolved) {
                    let brew_bin = if Path::new("/opt/homebrew/bin/brew").is_file() {
                        "/opt/homebrew/bin/brew"
                    } else if Path::new("/usr/local/bin/brew").is_file() {
                        "/usr/local/bin/brew"
                    } else {
                        "brew"
                    };
                    let ok = Command::new(brew_bin)
                        .args(["uninstall", "--", &formula])
                        .status()
                        .map(|s| s.success())
                        .unwrap_or(false);
                    if ok {
                        removed.push(format!("brew uninstall {formula}"));
                    } else {
                        failed.push(format!("执行 brew uninstall {formula} 失败"));
                    }
                } else {
                    failed.push(format!("无法解析 Homebrew 公式 {}", item.path));
                }
            }
            _ => {
                let p = PathBuf::from(&item.path);
                if let Err(e) = assert_safe_agent_target(&p, home) {
                    failed.push(e.to_string());
                    continue;
                }
                let sym_meta = match fs::symlink_metadata(&p) {
                    Ok(m) => m,
                    Err(_) => continue, // already removed (e.g. parent removed first)
                };
                if sym_meta.file_type().is_symlink() {
                    match fs::remove_file(&p) {
                        Ok(_) => removed.push(item.label.clone()),
                        Err(e) => failed.push(format!("{}: {e}", item.label)),
                    }
                } else {
                    match mcp::move_to_cage_trash(&p, home, "agents") {
                        Ok(dest) => {
                            freed_bytes = freed_bytes.saturating_add(item.size_bytes);
                            removed.push(item.label.clone());
                            trash_paths.push(dest.display().to_string());
                        }
                        Err(e) => failed.push(format!("{}: {e}", item.label)),
                    }
                }
            }
        }
    }

    let message = if failed.is_empty() && !removed.is_empty() {
        format!(
            "已完成「{}」卸载（处理 {} 项，已移入 Cage 回收站可随时恢复）。",
            plan.agent_name,
            removed.len()
        )
    } else if !removed.is_empty() {
        format!(
            "「{}」部分卸载完成（成功 {} 项，失败 {} 项：{}）。",
            plan.agent_name,
            removed.len(),
            failed.len(),
            failed.join("；")
        )
    } else {
        let reason = if failed.is_empty() {
            "未找到可执行的卸载项（目标可能已不存在）".to_string()
        } else {
            failed.join("；")
        };
        return Err(CageError::Command(format!(
            "卸载「{}」失败：{}",
            plan.agent_name, reason
        )));
    };

    if !removed.is_empty() {
        crate::system::invalidate_apps_cache();
    }

    Ok(AgentUninstallResult {
        agent_id: plan.agent_id.clone(),
        agent_name: plan.agent_name.clone(),
        dry_run: false,
        remove_config,
        removed,
        failed,
        trash_paths,
        freed_bytes,
        message,
    })
}

#[derive(Debug, Clone)]
struct RunningProc {
    name: String,
    argv: Vec<String>,
    full_cmd: String,
}

fn is_agent_running(spec: &AgentSpec, procs: &[RunningProc]) -> bool {
    procs.iter().any(|p| proc_matches_agent(p, spec))
}

fn proc_matches_agent(proc: &RunningProc, spec: &AgentSpec) -> bool {
    let argv0 = proc.argv.first().map(|s| s.as_str()).unwrap_or("");
    let argv0_base = argv0.rsplit('/').next().unwrap_or("");
    let in_app_bundle = argv0.contains(".app/contents/macos/");
    let matches_own_app = spec
        .app_names
        .iter()
        .any(|a| argv0.contains(&a.to_ascii_lowercase()));

    if !spec.cli_bins.is_empty() && (!in_app_bundle || matches_own_app) {
        for bin in spec.cli_bins {
            let bl = bin.to_ascii_lowercase();
            if argv0_base == bl || (argv0.is_empty() && proc.name == bl) {
                return true;
            }
            // Also detect script wrappers like `node /opt/homebrew/bin/<bin>`
            if matches!(argv0_base, "node" | "bun" | "deno" | "python" | "python3" | "ruby") {
                if let Some(arg1) = proc.argv.get(1) {
                    let arg1_base = arg1.rsplit('/').next().unwrap_or("");
                    if arg1_base == bl {
                        return true;
                    }
                }
            }
        }
    }

    spec.proc_needles.iter().any(|needle| {
        let nl = needle.to_ascii_lowercase();
        proc.full_cmd.contains(&nl)
    })
}

fn collect_running_processes() -> Vec<RunningProc> {
    let mut sys = System::new();
    let refresh = ProcessRefreshKind::nothing().with_cmd(UpdateKind::Always);
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, refresh);

    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for proc_info in sys.processes().values() {
        let name = proc_info.name().to_string_lossy().to_ascii_lowercase();
        if name == "cage" || name == "cage-desktop" || name == "cursoruiviewservice" {
            continue;
        }
        let argv: Vec<String> = proc_info
            .cmd()
            .iter()
            .map(|s| s.to_string_lossy().to_ascii_lowercase())
            .collect();
        let full_cmd = format!("{name} {}", argv.join(" "));
        if seen.insert(full_cmd.clone()) {
            out.push(RunningProc {
                name,
                argv,
                full_cmd,
            });
        }
    }
    out
}

fn count_entries_in_dirs(home: &Path, rel_dirs: &[&str]) -> usize {
    let mut total = 0usize;
    for r in rel_dirs {
        let dir = home.join(r);
        if let Ok(rd) = fs::read_dir(&dir) {
            total += rd
                .flatten()
                .filter(|e| {
                    let name = e.file_name().to_string_lossy().into_owned();
                    !name.starts_with('.')
                })
                .count();
        }
    }
    total
}

fn count_rules_in_paths(home: &Path, rel_paths: &[&str]) -> usize {
    let mut total = 0usize;
    for r in rel_paths {
        let p = home.join(r);
        if p.is_file() {
            total += 1;
        } else if p.is_dir() {
            if let Ok(rd) = fs::read_dir(&p) {
                total += rd
                    .flatten()
                    .filter(|e| !e.file_name().to_string_lossy().starts_with('.'))
                    .count();
            }
        }
    }
    total
}

fn display_tilde(path: &Path, home: &Path) -> String {
    if let Ok(rel) = path.strip_prefix(home) {
        format!("~/{}", rel.display())
    } else {
        path.display().to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_ids_are_unique() {
        let mut set = HashSet::new();
        for s in AGENT_SPECS {
            assert!(set.insert(s.id), "duplicate agent spec id: {}", s.id);
        }
        assert!(AGENT_SPECS.len() >= 24);
    }

    #[test]
    fn extracts_npm_and_brew_packages_from_resolved_paths() {
        let home = Path::new("/Users/dev");
        let scoped = Path::new("/Users/dev/.nvm/versions/node/v22.23.2/lib/node_modules/@openai/codex/bin/codex.js");
        let (npm_bin, pkg) = extract_npm_package_from_path(scoped, home).unwrap();
        assert_eq!(pkg, "@openai/codex");
        assert_eq!(npm_bin, PathBuf::from("/Users/dev/.nvm/versions/node/v22.23.2/bin/npm"));

        let unscoped = Path::new("/opt/homebrew/lib/node_modules/opencode-cli/bin.js");
        let (_, pkg2) = extract_npm_package_from_path(unscoped, home).unwrap();
        assert_eq!(pkg2, "opencode-cli");

        let brew = Path::new("/opt/homebrew/Cellar/aider/0.82.0/bin/aider");
        assert_eq!(extract_brew_formula_from_path(brew).as_deref(), Some("aider"));

        // Reject untrusted directories (including spoofed .npm-global/.volta/.nvm outside $HOME) and malicious package names
        assert!(extract_npm_package_from_path(Path::new("/tmp/evil/lib/node_modules/pkg/bin.js"), home).is_none());
        assert!(extract_npm_package_from_path(Path::new("/tmp/untrusted/.npm-global/lib/node_modules/pkg/bin.js"), home).is_none());
        assert!(extract_npm_package_from_path(Path::new("/tmp/repo/.volta/x/lib/node_modules/pkg/bin.js"), home).is_none());
        assert!(extract_npm_package_from_path(Path::new("/Users/other/.nvm/versions/node/v22/lib/node_modules/pkg/bin.js"), home).is_none());
        assert!(extract_npm_package_from_path(Path::new("/opt/homebrew/lib/node_modules/--evil/bin.js"), home).is_none());
        assert!(extract_brew_formula_from_path(Path::new("/tmp/Cellar/aider/1.0/bin/aider")).is_none());
        assert!(extract_brew_formula_from_path(Path::new("/opt/homebrew/Cellar/--force/1.0/bin/x")).is_none());
    }

    #[test]
    fn process_matching_avoids_dsh_handshake_false_positive_and_detects_bare_claude() {
        let dsh_spec = AGENT_SPECS.iter().find(|s| s.id == "deepseek-harness").unwrap();
        let claude_spec = AGENT_SPECS.iter().find(|s| s.id == "claude").unwrap();
        let claude_desktop_spec = AGENT_SPECS.iter().find(|s| s.id == "claude-desktop").unwrap();

        let crashpad = RunningProc {
            name: "chrome_crashpad_handler".into(),
            argv: vec![
                "/applications/google chrome.app/contents/frameworks/crashpad_handler".into(),
                "--handshake-fd=9".into(),
            ],
            full_cmd: "chrome_crashpad_handler /applications/google chrome.app/... --handshake-fd=9".into(),
        };
        assert!(!proc_matches_agent(&crashpad, dsh_spec), "crashpad --handshake-fd must not match deepseek-harness");

        let bare_dsh = RunningProc {
            name: "dsh".into(),
            argv: vec!["/users/dev/.local/bin/dsh".into()],
            full_cmd: "dsh /users/dev/.local/bin/dsh".into(),
        };
        assert!(proc_matches_agent(&bare_dsh, dsh_spec));

        let bare_claude = RunningProc {
            name: "claude".into(),
            argv: vec!["/users/dev/.local/bin/claude".into()],
            full_cmd: "claude /users/dev/.local/bin/claude".into(),
        };
        assert!(proc_matches_agent(&bare_claude, claude_spec), "bare claude CLI must be detected as running");
        assert!(!proc_matches_agent(&bare_claude, claude_desktop_spec));

        let desktop_claude = RunningProc {
            name: "claude".into(),
            argv: vec!["/applications/claude.app/contents/macos/claude".into()],
            full_cmd: "claude /applications/claude.app/contents/macos/claude".into(),
        };
        assert!(proc_matches_agent(&desktop_claude, claude_desktop_spec));
        assert!(!proc_matches_agent(&desktop_claude, claude_spec), "Claude Desktop must not trigger Claude Code CLI");
    }

    #[test]
    fn cli_finder_rejects_directory_symlinks_and_t3code_does_not_double_count() {
        let root = std::env::temp_dir().join(format!("cage_agent_unit9a1_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let fake_home = root.join("home");
        let t3_bin = fake_home.join(".t3/bin");
        fs::create_dir_all(&t3_bin).unwrap();
        let t3_exe = t3_bin.join("t3");
        fs::write(&t3_exe, "#!/bin/sh\necho hi\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&t3_exe, fs::Permissions::from_mode(0o755)).unwrap();
            let dir_target = root.join("some_dir");
            fs::create_dir_all(&dir_target).unwrap();
            std::os::unix::fs::symlink(&dir_target, t3_bin.join("claude")).unwrap();
        }
        assert!(
            find_all_cli_binaries_in(std::slice::from_ref(&t3_bin), &["claude"]).is_empty(),
            "symlink to directory must not be treated as CLI binary"
        );
        let t3_spec = AGENT_SPECS.iter().find(|s| s.id == "t3code").unwrap();
        let plan = build_agent_uninstall_plan_in(
            t3_spec,
            &fake_home,
            &[],
            std::slice::from_ref(&t3_bin),
            false,
            false,
        )
        .unwrap();
        assert_eq!(plan.program_items.len(), 1, "t3/bin should collapse child t3/bin/t3: {:?}", plan.program_items);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn cli_finder_ignores_directories_and_non_executables() {
        let dir = std::env::temp_dir().join(format!("cage_agent_cli_find_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("codex")).unwrap(); // directory named like CLI binary
        fs::write(dir.join("claude"), b"not executable").unwrap();
        let found = find_all_cli_binaries_in(std::slice::from_ref(&dir), &["codex", "claude"]);
        assert!(found.is_empty(), "must not match directories or non-executable files: {found:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn assert_safe_agent_target_blocks_system_prefixes_and_symlinked_parents() {
        let root = std::env::temp_dir().join(format!("cage_agent_sym_parent_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let fake_home = root.join("home");
        let docs = fake_home.join("Documents");
        fs::create_dir_all(&docs).unwrap();
        fs::write(docs.join("settings.json"), b"{}").unwrap();

        assert!(assert_safe_agent_target(Path::new("/System/Library/CoreServices"), &fake_home).is_err());
        assert!(assert_safe_agent_target(Path::new("/usr/bin/python3"), &fake_home).is_err());
        #[cfg(target_os = "macos")]
        assert!(assert_safe_agent_target(Path::new("/applications"), &fake_home).is_err());

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&docs, fake_home.join(".gemini")).unwrap();
            assert!(
                assert_safe_agent_target(&fake_home.join(".gemini/settings.json"), &fake_home).is_err(),
                "symlinked parent ~/.gemini must block deletion of child"
            );
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn blocks_protected_running_and_forbidden_root_paths() {
        let fake_home = std::env::temp_dir().join(format!("cage_agent_guard_{}", std::process::id()));
        let _ = fs::remove_dir_all(&fake_home);
        fs::create_dir_all(&fake_home).unwrap();

        assert!(assert_safe_agent_target(Path::new("/Applications"), &fake_home).is_err());
        assert!(assert_safe_agent_target(&fake_home, &fake_home).is_err());
        assert!(assert_safe_agent_target(&fake_home.join(".gemini"), &fake_home).is_err());
        assert!(assert_safe_agent_target(&fake_home.join(".agents"), &fake_home).is_err());
        assert!(assert_safe_agent_target(&fake_home.join(".config"), &fake_home).is_err());

        // Protected shared-agents cannot be uninstalled
        let shared_spec = AGENT_SPECS.iter().find(|s| s.id == "shared-agents").unwrap();
        let shared_plan = build_agent_uninstall_plan_in(shared_spec, &fake_home, &[], &[], false, false).unwrap();
        assert!(shared_plan.protected);
        assert!(execute_agent_uninstall_in(&shared_plan, &fake_home, true, false).is_err());

        let _ = fs::remove_dir_all(&fake_home);
    }

    #[test]
    fn uninstalls_agent_program_vs_config_and_protects_shared_gemini_dir() {
        let root = std::env::temp_dir().join(format!("cage_agent_sandbox_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let fake_home = root.join("home");
        let fake_apps = root.join("Applications");
        let fake_bin = fake_home.join(".local/bin");
        fs::create_dir_all(&fake_apps).unwrap();
        fs::create_dir_all(&fake_bin).unwrap();

        // 1. Test ZCode: fake .app + CLI symlink + exclusive ~/.zcode config
        let app_dir = fake_apps.join("ZCode.app");
        let app_inner = app_dir.join("Contents/Resources/zcode.cjs");
        fs::create_dir_all(app_inner.parent().unwrap()).unwrap();
        fs::write(&app_inner, "// fake app").unwrap();
        let cli_link = fake_bin.join("zcode");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&app_inner, &cli_link).unwrap();
        let zcode_cfg = fake_home.join(".zcode");
        fs::create_dir_all(&zcode_cfg).unwrap();
        fs::write(zcode_cfg.join("AGENTS.md"), "# ZCode").unwrap();

        let zcode_spec = AGENT_SPECS.iter().find(|s| s.id == "zcode").unwrap();

        // Running agent blocks real uninstall but allows dry-run
        let running_plan = build_agent_uninstall_plan_in(
            zcode_spec,
            &fake_home,
            std::slice::from_ref(&fake_apps),
            std::slice::from_ref(&fake_bin),
            true,
            false,
        )
        .unwrap();
        assert!(execute_agent_uninstall_in(&running_plan, &fake_home, false, true).is_ok());
        assert!(execute_agent_uninstall_in(&running_plan, &fake_home, false, false).is_err());

        // Non-running agent: remove_config = false keeps ~/.zcode intact, moves ZCode.app to trash
        let plan = build_agent_uninstall_plan_in(
            zcode_spec,
            &fake_home,
            std::slice::from_ref(&fake_apps),
            std::slice::from_ref(&fake_bin),
            false,
            false,
        )
        .unwrap();
        assert_eq!(plan.program_items.len(), 2); // ZCode.app + CLI symlink
        assert_eq!(plan.config_items.len(), 1); // ~/.zcode

        let res_prog = execute_agent_uninstall_in(&plan, &fake_home, false, false).unwrap();
        assert!(!app_dir.exists());
        assert!(fs::symlink_metadata(&cli_link).is_err());
        assert!(zcode_cfg.join("AGENTS.md").exists(), "config must be preserved when remove_config=false");
        assert!(!res_prog.trash_paths.is_empty());
        assert!(PathBuf::from(&res_prog.trash_paths[0]).exists());

        // Now remove_config = true removes ~/.zcode safely to trash
        let plan2 = build_agent_uninstall_plan_in(
            zcode_spec,
            &fake_home,
            std::slice::from_ref(&fake_apps),
            std::slice::from_ref(&fake_bin),
            false,
            false,
        )
        .unwrap();
        let res_cfg = execute_agent_uninstall_in(&plan2, &fake_home, true, false).unwrap();
        assert!(!zcode_cfg.exists());
        assert!(PathBuf::from(&res_cfg.trash_paths[0]).join("AGENTS.md").exists());

        // 2. Test Gemini CLI: MUST ONLY touch settings.json / GEMINI.md and NEVER touch ~/.gemini/antigravity!
        let agy_brain = fake_home.join(".gemini/antigravity/brain");
        fs::create_dir_all(&agy_brain).unwrap();
        fs::write(agy_brain.join("important.md"), "keep me!").unwrap();
        let gemini_settings = fake_home.join(".gemini/settings.json");
        fs::write(&gemini_settings, "{}").unwrap();
        let gemini_spec = AGENT_SPECS.iter().find(|s| s.id == "gemini").unwrap();
        let gplan = build_agent_uninstall_plan_in(
            gemini_spec,
            &fake_home,
            std::slice::from_ref(&fake_apps),
            std::slice::from_ref(&fake_bin),
            false,
            false,
        )
        .unwrap();
        execute_agent_uninstall_in(&gplan, &fake_home, true, false).unwrap();
        assert!(!gemini_settings.exists());
        assert!(
            agy_brain.join("important.md").exists(),
            "Uninstalling Gemini CLI MUST NEVER delete ~/.gemini/antigravity!"
        );

        let _ = fs::remove_dir_all(&root);
    }
}
