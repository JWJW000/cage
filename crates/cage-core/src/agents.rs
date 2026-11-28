use crate::guard;
use crate::mcp;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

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
        proc_needles: &["@anthropic-ai/claude-code", "/claude "],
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
        proc_needles: &["deepseek harness", "dsh"],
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
    let home = match dirs::home_dir() {
        Some(h) => h,
        None => return vec![],
    };

    let running_cmds = collect_running_process_strings();
    let mcp_servers = mcp::list_mcp_servers();
    let hooks = guard::list_agent_hooks();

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

        let running = spec.proc_needles.iter().any(|needle| {
            let nl = needle.to_ascii_lowercase();
            running_cmds.iter().any(|cmd| cmd.contains(&nl))
        });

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

fn find_cli_binary(home: &Path, bins: &[&str]) -> Option<PathBuf> {
    let mut search_dirs: Vec<PathBuf> = vec![
        home.join(".local/bin"),
        home.join(".t3/bin"),
        home.join(".cargo/bin"),
        PathBuf::from("/opt/homebrew/bin"),
        PathBuf::from("/usr/local/bin"),
    ];
    if let Ok(path_var) = std::env::var("PATH") {
        for p in std::env::split_paths(&path_var) {
            search_dirs.push(p);
        }
    }
    for bin in bins {
        for d in &search_dirs {
            let cand = d.join(bin);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

fn collect_running_process_strings() -> Vec<String> {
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
        let cmd = proc_info
            .cmd()
            .iter()
            .map(|s| s.to_string_lossy())
            .collect::<Vec<_>>()
            .join(" ")
            .to_ascii_lowercase();
        let line = format!("{name} {cmd}");
        if seen.insert(line.clone()) {
            out.push(line);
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
}
