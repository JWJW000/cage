use crate::approval_bridge::APPROVAL_LISTENER_ONLINE;
use crate::tray::expand_tilde_path;
use cage_core::agents::{build_agent_uninstall_plan, discover_local_agents, uninstall_agent as core_uninstall_agent, AgentUninstallPlan, AgentUninstallResult, DetectedAgent};
use cage_core::audit::{fix_audit_finding, fix_file_permissions, fix_gitignore_env, run_audit_multi, AuditReport};
use cage_core::config::{load_config, LlmProviderConfig};
use cage_core::diet::{analyze_context_diet_for_agent as core_analyze_context_diet_for_agent, apply_claudeignore_diet as core_apply_claudeignore_diet, ClaudeIgnoreApplyResult, ContextDietReport};
use cage_core::doctor::DoctorReport;
use cage_core::guard::{add_custom_rule, claude_hook_status, delete_custom_rule, evaluate_command, install_agent_hook, install_claude_hook, list_agent_hooks, list_guard_rules, read_guard_events, set_rule_mode, uninstall_agent_hook, uninstall_claude_hook, AgentHookInfo, GuardEvent, GuardRuleInfo, GuardVerdict, HookInstallResult, HookStatus};
use cage_core::llm::{builtin_presets, discover_local_sources, fetch_provider_models, import_local_sources, test_provider_model, LlmFetchModelsResult, LlmPresetDef, LlmTestResult, LocalImportPick, LocalImportResult, LocalImportSource};
use cage_core::mcp::{enable_claude_tool_search, get_cage_mcp_status as core_get_cage_mcp_status, get_mcp_overview, list_mcp_servers, register_cage_mcp_multi, sync_mcp_servers, toggle_mcp_server, uninstall_mcp_server, uninstall_skill_or_rule, CageMcpStatusOverview, ManagedMcpServer, McpActionResult, McpOverview, McpSyncResult, McpUninstallResult, SkillUninstallResult};
use cage_core::mcp_security::{default_pin_store_path, pin_mcp_server_with_options, probe_all_mcp_servers_with_options, unpin_mcp_server_with_options as core_unpin_mcp_server_with_options, McpPinRecord, McpSecurityReport};
use cage_core::memory::test_llm_connection;
use cage_core::git_gate::{run_pre_commit_gate as core_run_pre_commit_gate, scan_git_diff_secrets as core_scan_git_diff_secrets, PreCommitGateReport, StagedSecretsReport};
use cage_core::mcp_gateway::{get_mcp_gateway_clients_status as core_get_mcp_gateway_clients_status, get_mcp_gateway_status as core_get_mcp_gateway_status, refresh_gateway_catalog as core_refresh_gateway_catalog, register_gateway_multi as core_register_gateway_multi, McpGatewayStatus};
use cage_core::memory_sync::{get_pre_commit_git_hook_status as core_get_pre_commit_git_hook_status, install_pre_commit_git_hook as core_install_pre_commit_git_hook, uninstall_pre_commit_git_hook as core_uninstall_pre_commit_git_hook, MemoryGitHookResult, MemoryGitHookStatus};
use cage_core::policy::{init_repo_policy as core_init_repo_policy, inspect_repo_policy as core_inspect_repo_policy, revoke_repo_policy as core_revoke_repo_policy, trust_repo_policy as core_trust_repo_policy, write_repo_policy_spec as core_write_repo_policy_spec, RepoPolicyReport, RepoPolicySpec};
use cage_core::ports::scan_ports_cached;
use cage_core::sandbox::{preview_sandbox_profile_with_options, SandboxEnvPolicy, SandboxProfileKind, SandboxProfilePreview};
use cage_core::trace::{summarize_tool_traces as core_summarize_tool_traces, ToolTraceReport};
use cage_core::skills_guard::{audit_repo_trust as core_audit_repo_trust, scan_skills_security as core_scan_skills_security, scrub_repo_local_settings as core_scrub_repo_local_settings, sync_skill_to_agents as core_sync_skill_to_agents, RepoTrustReport, ScrubLocalSettingsResult, SkillSyncResult, SkillsSecurityReport};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::time::Duration;

#[tauri::command]
pub(crate) async fn get_audit() -> Result<AuditReport, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let mut dirs_to_check: Vec<PathBuf> = Vec::new();
        if let Ok(ports) = scan_ports_cached(true, Duration::from_secs(3)) {
            for p in ports {
                if let Some(c) = p.cwd {
                    let pb = PathBuf::from(c);
                    if pb.exists() {
                        dirs_to_check.push(pb);
                    }
                }
            }
        }
        run_audit_multi(&dirs_to_check)
    })
    .await
    .map_err(|e| format!("安全审计异常: {e}"))
}


#[tauri::command]
pub(crate) async fn get_mcp_servers() -> Result<Vec<ManagedMcpServer>, String> {
    tauri::async_runtime::spawn_blocking(list_mcp_servers)
        .await
        .map_err(|e| format!("读取 MCP 异常: {e}"))
}


#[tauri::command]
pub(crate) async fn get_mcp_hub() -> Result<McpOverview, String> {
    tauri::async_runtime::spawn_blocking(get_mcp_overview)
        .await
        .map_err(|e| format!("读取 MCP 中心异常: {e}"))
}


#[tauri::command]
pub(crate) async fn set_mcp_enabled(
    source_id: String,
    name: String,
    enabled: bool,
    dry_run: bool,
) -> Result<McpActionResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        toggle_mcp_server(&source_id, &name, enabled, dry_run)
    })
    .await
    .map_err(|e| format!("切换 MCP 异常: {e}"))?
    .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn sync_mcp(from_id: String, to_id: String, dry_run: bool) -> Result<McpSyncResult, String> {
    tauri::async_runtime::spawn_blocking(move || sync_mcp_servers(&from_id, &to_id, dry_run))
        .await
        .map_err(|e| format!("同步 MCP 异常: {e}"))?
        .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn optimize_tool_search(dry_run: bool) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || enable_claude_tool_search(dry_run))
        .await
        .map_err(|e| format!("优化配置异常: {e}"))?
        .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn uninstall_mcp(
    source_id: String,
    name: String,
    dry_run: bool,
) -> Result<McpUninstallResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        uninstall_mcp_server(&source_id, &name, dry_run)
    })
    .await
    .map_err(|e| format!("卸载 MCP 异常: {e}"))?
    .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn uninstall_skill(path: String, dry_run: bool) -> Result<SkillUninstallResult, String> {
    tauri::async_runtime::spawn_blocking(move || uninstall_skill_or_rule(&path, dry_run))
        .await
        .map_err(|e| format!("卸载技能异常: {e}"))?
        .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn get_agent_uninstall_plan(agent_id: String) -> Result<AgentUninstallPlan, String> {
    tauri::async_runtime::spawn_blocking(move || build_agent_uninstall_plan(&agent_id))
        .await
        .map_err(|e| format!("扫描卸载计划线程异常: {e}"))?
        .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn uninstall_agent(
    agent_id: String,
    remove_config: bool,
    dry_run: bool,
) -> Result<AgentUninstallResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        core_uninstall_agent(&agent_id, remove_config, dry_run)
    })
    .await
    .map_err(|e| format!("执行卸载线程异常: {e}"))?
    .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn check_guard_command(command: String) -> Result<GuardVerdict, String> {
    tauri::async_runtime::spawn_blocking(move || evaluate_command(&command))
        .await
        .map_err(|e| format!("检测护栏命令异常: {e}"))
}


#[tauri::command]
pub(crate) async fn get_guard_status() -> Result<HookStatus, String> {
    tauri::async_runtime::spawn_blocking(claude_hook_status)
        .await
        .map_err(|e| format!("读取护栏状态异常: {e}"))
}


#[tauri::command]
pub(crate) async fn get_agent_hooks() -> Result<Vec<AgentHookInfo>, String> {
    tauri::async_runtime::spawn_blocking(list_agent_hooks)
        .await
        .map_err(|e| format!("读取 Agent 钩子状态异常: {e}"))
}


#[tauri::command]
pub(crate) async fn install_guard(dry_run: bool) -> Result<HookInstallResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let res = install_claude_hook(dry_run, None);
        if !dry_run && res.is_ok() {
            cage_core::doctor::invalidate_doctor_cache();
        }
        res
    })
    .await
    .map_err(|e| format!("安装护栏钩子线程异常: {e}"))?
    .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn uninstall_guard(dry_run: bool) -> Result<HookInstallResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let res = uninstall_claude_hook(dry_run);
        if !dry_run && res.is_ok() {
            cage_core::doctor::invalidate_doctor_cache();
        }
        res
    })
    .await
    .map_err(|e| format!("卸载护栏钩子线程异常: {e}"))?
    .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn install_hook_for_agent(
    agent_id: String,
    dry_run: bool,
) -> Result<HookInstallResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let res = install_agent_hook(&agent_id, dry_run, None);
        if !dry_run && res.is_ok() {
            cage_core::doctor::invalidate_doctor_cache();
        }
        res
    })
    .await
    .map_err(|e| format!("安装护栏钩子线程异常: {e}"))?
    .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn uninstall_hook_for_agent(
    agent_id: String,
    dry_run: bool,
) -> Result<HookInstallResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let res = uninstall_agent_hook(&agent_id, dry_run);
        if !dry_run && res.is_ok() {
            cage_core::doctor::invalidate_doctor_cache();
        }
        res
    })
    .await
    .map_err(|e| format!("卸载护栏钩子线程异常: {e}"))?
    .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn get_guard_rules() -> Result<Vec<GuardRuleInfo>, String> {
    tauri::async_runtime::spawn_blocking(list_guard_rules)
        .await
        .map_err(|e| format!("读取护栏规则异常: {e}"))
}


#[tauri::command]
pub(crate) async fn update_guard_rule_mode(
    rule_id: String,
    mode: String,
) -> Result<Vec<GuardRuleInfo>, String> {
    tauri::async_runtime::spawn_blocking(move || set_rule_mode(&rule_id, &mode))
        .await
        .map_err(|e| format!("更新规则模式线程异常: {e}"))?
        .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn create_custom_guard_rule(
    name: String,
    pattern: String,
    decision: String,
    reason: String,
) -> Result<Vec<GuardRuleInfo>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        add_custom_rule(&name, &pattern, &decision, &reason)
    })
    .await
    .map_err(|e| format!("创建自定义规则线程异常: {e}"))?
    .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn remove_custom_guard_rule(rule_id: String) -> Result<Vec<GuardRuleInfo>, String> {
    tauri::async_runtime::spawn_blocking(move || delete_custom_rule(&rule_id))
        .await
        .map_err(|e| format!("删除自定义规则线程异常: {e}"))?
        .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn get_guard_events(limit: usize) -> Result<Vec<GuardEvent>, String> {
    tauri::async_runtime::spawn_blocking(move || read_guard_events(limit.clamp(1, 100)))
        .await
        .map_err(|e| format!("读取护栏事件异常: {e}"))
}


#[tauri::command]
pub(crate) async fn fix_audit_permissions(target: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let res = fix_file_permissions(&target);
        if res.is_ok() {
            cage_core::doctor::invalidate_doctor_cache();
        }
        res
    })
    .await
    .map_err(|e| format!("修复权限线程异常: {e}"))?
    .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn fix_audit_gitignore(repo_dir: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || fix_gitignore_env(&repo_dir))
        .await
        .map_err(|e| format!("修复 .gitignore 线程异常: {e}"))?
        .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn get_local_agents() -> Result<Vec<DetectedAgent>, String> {
    tauri::async_runtime::spawn_blocking(discover_local_agents)
        .await
        .map_err(|e| format!("扫描本机 Agent 异常: {e}"))
}


#[tauri::command]
pub(crate) async fn get_cage_mcp_status() -> Result<CageMcpStatusOverview, String> {
    tauri::async_runtime::spawn_blocking(core_get_cage_mcp_status)
        .await
        .map_err(|e| format!("读取 Cage MCP 状态异常: {e}"))
}


#[tauri::command]
pub(crate) async fn register_cage_mcp(agent_id: String, dry_run: bool) -> Result<Vec<McpActionResult>, String> {
    tauri::async_runtime::spawn_blocking(move || register_cage_mcp_multi(&agent_id, dry_run))
        .await
        .map_err(|e| format!("注册 Cage MCP 线程异常: {e}"))?
        .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn audit_repo_trust_cmd(project_path: String) -> Result<RepoTrustReport, String> {
    tauri::async_runtime::spawn_blocking(move || core_audit_repo_trust(&project_path))
        .await
        .map_err(|e| format!("仓库信任前体检异常: {e}"))?
        .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn scrub_repo_local_settings_cmd(
    project_path: String,
    dry_run: Option<bool>,
) -> Result<ScrubLocalSettingsResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        core_scrub_repo_local_settings(&project_path, dry_run.unwrap_or(false))
    })
    .await
    .map_err(|e| format!("清洗本地权限白名单异常: {e}"))?
    .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn scan_skills_security_cmd() -> Result<SkillsSecurityReport, String> {
    tauri::async_runtime::spawn_blocking(core_scan_skills_security)
        .await
        .map_err(|e| format!("扫描技能安全异常: {e}"))
}


#[tauri::command]
pub(crate) async fn sync_skill_cross_agent(
    skill_name: String,
    targets: Vec<String>,
    dry_run: Option<bool>,
) -> Result<SkillSyncResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        core_sync_skill_to_agents(&skill_name, &targets, dry_run.unwrap_or(false))
    })
    .await
    .map_err(|e| format!("跨 Agent 同步技能异常: {e}"))?
    .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn preview_sandbox_profile_cmd(
    profile: String,
    workspace: Option<String>,
    env_policy: Option<String>,
    allow_write: Option<Vec<String>>,
    pass_env: Option<Vec<String>>,
) -> Result<SandboxProfilePreview, String> {
    tauri::async_runtime::spawn_blocking(move || -> Result<SandboxProfilePreview, String> {
        let kind = SandboxProfileKind::parse(&profile).map_err(|e| e.to_string())?;
        let parsed_env = match env_policy
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(ep) => Some(SandboxEnvPolicy::parse(ep).map_err(|e| e.to_string())?),
            None => None,
        };
        let ws = workspace
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(|s| expand_tilde_path(&s))
            .or_else(|| std::env::current_dir().ok())
            .unwrap_or_else(|| PathBuf::from("."));
        let extra_paths: Vec<PathBuf> = allow_write
            .unwrap_or_default()
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(|s| expand_tilde_path(&s))
            .collect();
        let clean_pass_env: Vec<String> = pass_env
            .unwrap_or_default()
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        Ok(preview_sandbox_profile_with_options(
            kind,
            &ws,
            &extra_paths,
            parsed_env,
            &clean_pass_env,
        ))
    })
    .await
    .map_err(|e| format!("生成沙箱配置预览异常: {e}"))?
}


#[tauri::command]
pub(crate) async fn test_llm_config() -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(test_llm_connection)
        .await
        .map_err(|e| format!("LLM 测试线程异常: {e}"))?
        .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) fn get_llm_presets() -> Vec<LlmPresetDef> {
    builtin_presets()
}


#[tauri::command]
pub(crate) async fn discover_local_llm_sources() -> Result<Vec<LocalImportSource>, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let cfg = load_config();
        discover_local_sources(&cfg)
    })
    .await
    .map_err(|e| format!("扫描本机模型源异常: {e}"))
}


#[tauri::command]
pub(crate) async fn import_local_llm_sources(
    picks: Vec<LocalImportPick>,
) -> Result<LocalImportResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let mut res = import_local_sources(&picks)?;
        res.config = res.config.masked_for_output();
        Ok(res)
    })
    .await
    .map_err(|e| format!("导入本机模型源失败: {e}"))?
    .map_err(|e: cage_core::CageError| e.to_string())
}


#[tauri::command]
pub(crate) async fn fetch_llm_models(mut provider: LlmProviderConfig) -> Result<LlmFetchModelsResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let disk = load_config();
        if let Some(orig) = disk.llm_hub.providers.iter().find(|p| p.id == provider.id) {
            if let Err(err) = provider.try_restore_masked_secrets_from(orig) {
                return Err(err.to_string());
            }
        }
        Ok(fetch_provider_models(&provider))
    })
    .await
    .map_err(|e| format!("拉取模型列表失败: {e}"))?
}


#[tauri::command]
pub(crate) async fn test_llm_provider(
    mut provider: LlmProviderConfig,
    model_id: Option<String>,
) -> Result<LlmTestResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let disk = load_config();
        if let Some(orig) = disk.llm_hub.providers.iter().find(|p| p.id == provider.id) {
            if let Err(err) = provider.try_restore_masked_secrets_from(orig) {
                return Err(err.to_string());
            }
        }
        Ok(test_provider_model(&provider, model_id.as_deref()))
    })
    .await
    .map_err(|e| format!("连通测试失败: {e}"))?
}


#[tauri::command]
pub(crate) async fn probe_mcp_servers(cwd: Option<String>) -> Result<McpSecurityReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let cwd_pb = cwd
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(expand_tilde_path);
        let pin_path = default_pin_store_path();
        probe_all_mcp_servers_with_options(
            cwd_pb.as_deref(),
            Duration::from_secs(5),
            pin_path.as_deref(),
        )
    })
    .await
    .map_err(|e| format!("探测 MCP 安全状态异常: {e}"))
}


#[tauri::command]
pub(crate) async fn pin_mcp_server(
    source: String,
    server_name: String,
    cwd: Option<String>,
) -> Result<McpPinRecord, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let cwd_pb = cwd
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(expand_tilde_path);
        let pin_path = default_pin_store_path();
        let res = pin_mcp_server_with_options(
            &source,
            &server_name,
            cwd_pb.as_deref(),
            Duration::from_secs(5),
            pin_path.as_deref(),
        );
        if res.is_ok() {
            cage_core::doctor::invalidate_doctor_cache();
        }
        res
    })
    .await
    .map_err(|e| format!("锁定 MCP 工具签名异常: {e}"))?
    .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn unpin_mcp_server(
    source: String,
    server_name: String,
    cwd: Option<String>,
) -> Result<bool, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let cwd_pb = cwd
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(expand_tilde_path);
        let pin_path = default_pin_store_path();
        let res = core_unpin_mcp_server_with_options(
            &source,
            &server_name,
            cwd_pb.as_deref(),
            pin_path.as_deref(),
        );
        if res.is_ok() {
            cage_core::doctor::invalidate_doctor_cache();
        }
        res
    })
    .await
    .map_err(|e| format!("解除 MCP 工具锁定失败: {e}"))?
    .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn auto_fix_audit_finding(id: String, target: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let res = fix_audit_finding(&id, &target);
        if res.is_ok() {
            cage_core::doctor::invalidate_doctor_cache();
        }
        res
    })
    .await
    .map_err(|e| format!("自动修复审计项异常: {e}"))?
    .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn scan_staged_secrets_cmd(
    project_path: String,
    base_ref: Option<String>,
) -> Result<StagedSecretsReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        core_scan_git_diff_secrets(&project_path, true, base_ref.as_deref())
    })
    .await
    .map_err(|e| format!("扫描暂存区密钥线程异常: {e}"))?
    .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn run_pre_commit_gate_cmd(
    project_path: String,
    fail_on_broken_memory: bool,
) -> Result<PreCommitGateReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        core_run_pre_commit_gate(&project_path, fail_on_broken_memory)
    })
    .await
    .map_err(|e| format!("执行提交门禁线程异常: {e}"))?
    .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn get_pre_commit_hook_status_cmd(
    project_path: String,
) -> Result<MemoryGitHookStatus, String> {
    tauri::async_runtime::spawn_blocking(move || {
        core_get_pre_commit_git_hook_status(&project_path)
    })
    .await
    .map_err(|e| format!("读取提交门禁状态异常: {e}"))?
    .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn install_pre_commit_hook_cmd(
    project_path: String,
    fail_on_broken_memory: bool,
    dry_run: bool,
) -> Result<MemoryGitHookResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        core_install_pre_commit_git_hook(&project_path, fail_on_broken_memory, dry_run)
    })
    .await
    .map_err(|e| format!("安装提交门禁钩子异常: {e}"))?
    .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn uninstall_pre_commit_hook_cmd(
    project_path: String,
) -> Result<MemoryGitHookResult, String> {
    tauri::async_runtime::spawn_blocking(move || core_uninstall_pre_commit_git_hook(&project_path))
        .await
        .map_err(|e| format!("卸载提交门禁钩子异常: {e}"))?
        .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn get_mcp_gateway_status_cmd(
    source_filter: Option<String>,
) -> Result<McpGatewayStatus, String> {
    tauri::async_runtime::spawn_blocking(move || {
        core_get_mcp_gateway_status(source_filter.as_deref())
    })
    .await
    .map_err(|e| format!("读取 MCP 网关状态异常: {e}"))
}


#[tauri::command]
pub(crate) async fn refresh_mcp_gateway_catalog_cmd(
    source_filter: Option<String>,
) -> Result<McpGatewayStatus, String> {
    tauri::async_runtime::spawn_blocking(move || {
        core_refresh_gateway_catalog(source_filter.as_deref(), Duration::from_secs(6))
    })
    .await
    .map_err(|e| format!("刷新 MCP 网关目录异常: {e}"))?
    .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn get_tool_trace_cmd(
    hours: Option<u32>,
    limit: Option<usize>,
) -> Result<ToolTraceReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        core_summarize_tool_traces(hours.unwrap_or(24), limit.unwrap_or(40))
    })
    .await
    .map_err(|e| format!("读取工具追踪异常: {e}"))
}


#[tauri::command]
pub(crate) async fn run_doctor_cmd(fix: bool) -> Result<DoctorReport, String> {
    let approval_online = Some(APPROVAL_LISTENER_ONLINE.load(Ordering::Relaxed));
    tauri::async_runtime::spawn_blocking(move || {
        if fix {
            cage_core::doctor::run_doctor_with_options(true, approval_online)
        } else {
            cage_core::doctor::run_doctor_cached(Duration::from_secs(15), approval_online)
        }
    })
    .await
    .map_err(|e| format!("执行系统体检异常: {e}"))
}


#[tauri::command]
pub(crate) async fn analyze_context_diet_cmd(
    project_path: String,
    agent: Option<String>,
) -> Result<ContextDietReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        core_analyze_context_diet_for_agent(&project_path, agent.as_deref())
    })
    .await
    .map_err(|e| format!("分析上下文瘦身异常: {e}"))?
    .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn apply_claudeignore_diet_cmd(
    project_path: String,
    patterns: Vec<String>,
    dry_run: bool,
) -> Result<ClaudeIgnoreApplyResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        core_apply_claudeignore_diet(&project_path, &patterns, dry_run)
    })
    .await
    .map_err(|e| format!("更新 .claudeignore 异常: {e}"))?
    .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn inspect_repo_policy_cmd(project_path: String) -> Result<RepoPolicyReport, String> {
    tauri::async_runtime::spawn_blocking(move || core_inspect_repo_policy(&project_path))
        .await
        .map_err(|e| format!("检查仓级策略异常: {e}"))?
        .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn init_repo_policy_cmd(
    project_path: String,
    preset: String,
    force: bool,
    auto_trust: bool,
) -> Result<RepoPolicyReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let res = core_init_repo_policy(&project_path, &preset, force, auto_trust);
        if res.is_ok() {
            cage_core::doctor::invalidate_doctor_cache();
        }
        res
    })
    .await
    .map_err(|e| format!("初始化仓级策略异常: {e}"))?
    .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn write_repo_policy_cmd(
    project_path: String,
    spec: RepoPolicySpec,
    force: bool,
    auto_trust: bool,
) -> Result<RepoPolicyReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let res = core_write_repo_policy_spec(&project_path, &spec, force, auto_trust);
        if res.is_ok() {
            cage_core::doctor::invalidate_doctor_cache();
        }
        res
    })
    .await
    .map_err(|e| format!("保存仓级策略异常: {e}"))?
    .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn trust_repo_policy_cmd(
    project_path: String,
    force: bool,
) -> Result<RepoPolicyReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let res = core_trust_repo_policy(&project_path, force);
        if res.is_ok() {
            cage_core::doctor::invalidate_doctor_cache();
        }
        res
    })
    .await
    .map_err(|e| format!("信任仓级策略异常: {e}"))?
    .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn revoke_repo_policy_cmd(project_path: String) -> Result<RepoPolicyReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let res = core_revoke_repo_policy(&project_path);
        if res.is_ok() {
            cage_core::doctor::invalidate_doctor_cache();
        }
        res
    })
    .await
    .map_err(|e| format!("撤销仓级策略信任异常: {e}"))?
    .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn check_repo_policy_cmd(
    project_path: String,
    cmd: Option<String>,
    write_path: Option<String>,
    mcp_call: Option<String>,
) -> Result<cage_core::policy::PolicyCheckReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        cage_core::policy::evaluate_policy_check(
            &project_path,
            cmd.as_deref(),
            write_path.as_deref(),
            mcp_call.as_deref(),
        )
    })
    .await
    .map_err(|e| format!("模拟仓级策略检查异常: {e}"))?
    .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn reset_tool_trace_loop_cmd(cwd: Option<String>) -> Result<bool, String> {
    tauri::async_runtime::spawn_blocking(move || {
        cage_core::trace::record_loop_reset_marker(cwd.as_deref(), None)?;
        cage_core::doctor::invalidate_doctor_cache();
        Ok::<bool, cage_core::CageError>(true)
    })
    .await
    .map_err(|e| format!("重置死循环熔断异常: {e}"))?
    .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn register_mcp_gateway_cmd(
    agent_id: String,
    dry_run: bool,
) -> Result<Vec<McpActionResult>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let res = core_register_gateway_multi(&agent_id, dry_run);
        if !dry_run && res.is_ok() {
            cage_core::doctor::invalidate_doctor_cache();
        }
        res
    })
    .await
    .map_err(|e| format!("接入 MCP 网关线程异常: {e}"))?
    .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn get_mcp_gateway_clients_status_cmd() -> Result<CageMcpStatusOverview, String> {
    tauri::async_runtime::spawn_blocking(core_get_mcp_gateway_clients_status)
        .await
        .map_err(|e| format!("读取 MCP 网关接入状态异常: {e}"))
}


#[tauri::command]
pub(crate) async fn migrate_mcp_gateway_cmd(
    agent_id: String,
    dry_run: bool,
    rollback: bool,
) -> Result<cage_core::mcp_gateway::GatewayMigrateResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let res = cage_core::mcp_gateway::migrate_client_to_gateway(&agent_id, dry_run, rollback);
        if !dry_run && res.is_ok() {
            cage_core::doctor::invalidate_doctor_cache();
        }
        res
    })
    .await
    .map_err(|e| format!("迁移 MCP 网关线程异常: {e}"))?
    .map_err(|e| e.to_string())
}


#[tauri::command]
pub(crate) async fn diff_mcp_pin_cmd(
    server_name: String,
    source_id: Option<String>,
) -> Result<cage_core::mcp_security::McpPinDiffReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        cage_core::mcp_security::diff_mcp_pin(&server_name, source_id.as_deref())
    })
    .await
    .map_err(|e| format!("对比 MCP 指纹差异线程异常: {e}"))?
    .map_err(|e| e.to_string())
}

