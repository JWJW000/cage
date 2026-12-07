use super::{
    active_dev_port_cwds, expand_trimmed_path, spawn_blocking_invalidating_doctor,
    spawn_blocking_ok, spawn_blocking_res,
};
use crate::approval_bridge::APPROVAL_LISTENER_ONLINE;
use crate::tray::expand_tilde_path;
use cage_core::agents::{
    build_agent_uninstall_plan, discover_local_agents, uninstall_agent as core_uninstall_agent,
    AgentUninstallPlan, AgentUninstallResult, DetectedAgent,
};
use cage_core::audit::{
    fix_audit_finding, fix_file_permissions, fix_gitignore_env, run_audit_multi, AuditReport,
};
use cage_core::config::{load_config, LlmProviderConfig};
use cage_core::diet::{
    analyze_context_diet_for_agent as core_analyze_context_diet_for_agent,
    apply_claudeignore_diet as core_apply_claudeignore_diet, ClaudeIgnoreApplyResult,
    ContextDietReport,
};
use cage_core::doctor::DoctorReport;
use cage_core::git_gate::{
    run_pre_commit_gate as core_run_pre_commit_gate,
    scan_git_diff_secrets as core_scan_git_diff_secrets, PreCommitGateReport, StagedSecretsReport,
};
use cage_core::guard::{
    add_custom_rule, claude_hook_status, delete_custom_rule, evaluate_command, install_agent_hook,
    install_claude_hook, list_agent_hooks, list_guard_rules, read_guard_events, set_rule_mode,
    uninstall_agent_hook, uninstall_claude_hook, AgentHookInfo, GuardEvent, GuardRuleInfo,
    GuardVerdict, HookInstallResult, HookStatus,
};
use cage_core::llm::{
    builtin_presets, discover_local_sources, fetch_provider_models, import_local_sources,
    test_provider_model, LlmFetchModelsResult, LlmPresetDef, LlmTestResult, LocalImportPick,
    LocalImportResult, LocalImportSource,
};
use cage_core::mcp::{
    enable_claude_tool_search, get_cage_mcp_status as core_get_cage_mcp_status, get_mcp_overview,
    list_mcp_servers, register_cage_mcp_multi, sync_mcp_servers, toggle_mcp_server,
    uninstall_mcp_server, uninstall_skill_or_rule, CageMcpStatusOverview, ManagedMcpServer,
    McpActionResult, McpOverview, McpSyncResult, McpUninstallResult, SkillUninstallResult,
};
use cage_core::mcp_gateway::{
    get_mcp_gateway_clients_status as core_get_mcp_gateway_clients_status,
    get_mcp_gateway_status as core_get_mcp_gateway_status,
    refresh_gateway_catalog as core_refresh_gateway_catalog,
    register_gateway_multi as core_register_gateway_multi, McpGatewayStatus,
};
use cage_core::mcp_security::{
    default_pin_store_path, pin_mcp_server_with_options, probe_all_mcp_servers_with_options,
    unpin_mcp_server_with_options as core_unpin_mcp_server_with_options, McpPinRecord,
    McpSecurityReport,
};
use cage_core::memory::test_llm_connection;
use cage_core::memory_sync::{
    get_pre_commit_git_hook_status as core_get_pre_commit_git_hook_status,
    install_pre_commit_git_hook as core_install_pre_commit_git_hook,
    uninstall_pre_commit_git_hook as core_uninstall_pre_commit_git_hook, MemoryGitHookResult,
    MemoryGitHookStatus,
};
use cage_core::policy::{
    init_repo_policy as core_init_repo_policy, inspect_repo_policy as core_inspect_repo_policy,
    revoke_repo_policy as core_revoke_repo_policy, trust_repo_policy as core_trust_repo_policy,
    write_repo_policy_spec as core_write_repo_policy_spec, RepoPolicyReport, RepoPolicySpec,
};
use cage_core::sandbox::{
    preview_sandbox_profile_with_options, SandboxEnvPolicy, SandboxProfileKind,
    SandboxProfilePreview,
};
use cage_core::skills_guard::{
    audit_repo_trust as core_audit_repo_trust, scan_skills_security as core_scan_skills_security,
    scrub_repo_local_settings as core_scrub_repo_local_settings,
    sync_skill_to_agents as core_sync_skill_to_agents, RepoTrustReport, ScrubLocalSettingsResult,
    SkillSyncResult, SkillsSecurityReport,
};
use cage_core::trace::{summarize_tool_traces as core_summarize_tool_traces, ToolTraceReport};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::time::Duration;

#[tauri::command]
pub(crate) async fn get_audit() -> Result<AuditReport, String> {
    spawn_blocking_ok("安全审计异常", || {
        let dirs_to_check = active_dev_port_cwds();
        run_audit_multi(&dirs_to_check)
    })
    .await
}

#[tauri::command]
pub(crate) async fn get_mcp_servers() -> Result<Vec<ManagedMcpServer>, String> {
    spawn_blocking_ok("读取 MCP 异常", list_mcp_servers).await
}

#[tauri::command]
pub(crate) async fn get_mcp_hub() -> Result<McpOverview, String> {
    spawn_blocking_ok("读取 MCP 中心异常", get_mcp_overview).await
}

#[tauri::command]
pub(crate) async fn set_mcp_enabled(
    source_id: String,
    name: String,
    enabled: bool,
    dry_run: bool,
) -> Result<McpActionResult, String> {
    spawn_blocking_invalidating_doctor("切换 MCP 异常", !dry_run, move || {
        toggle_mcp_server(&source_id, &name, enabled, dry_run)
    })
    .await
}

#[tauri::command]
pub(crate) async fn sync_mcp(
    from_id: String,
    to_id: String,
    dry_run: bool,
) -> Result<McpSyncResult, String> {
    spawn_blocking_invalidating_doctor("同步 MCP 异常", !dry_run, move || {
        sync_mcp_servers(&from_id, &to_id, dry_run)
    })
    .await
}

#[tauri::command]
pub(crate) async fn optimize_tool_search(dry_run: bool) -> Result<String, String> {
    spawn_blocking_res("优化配置异常", move || enable_claude_tool_search(dry_run)).await
}

#[tauri::command]
pub(crate) async fn uninstall_mcp(
    source_id: String,
    name: String,
    dry_run: bool,
) -> Result<McpUninstallResult, String> {
    spawn_blocking_invalidating_doctor("卸载 MCP 异常", !dry_run, move || {
        uninstall_mcp_server(&source_id, &name, dry_run)
    })
    .await
}

#[tauri::command]
pub(crate) async fn uninstall_skill(
    path: String,
    dry_run: bool,
) -> Result<SkillUninstallResult, String> {
    spawn_blocking_res("卸载技能异常", move || {
        uninstall_skill_or_rule(&path, dry_run)
    })
    .await
}

#[tauri::command]
pub(crate) async fn get_agent_uninstall_plan(
    agent_id: String,
) -> Result<AgentUninstallPlan, String> {
    spawn_blocking_res("扫描卸载计划线程异常", move || {
        build_agent_uninstall_plan(&agent_id)
    })
    .await
}

#[tauri::command]
pub(crate) async fn uninstall_agent(
    agent_id: String,
    remove_config: bool,
    dry_run: bool,
) -> Result<AgentUninstallResult, String> {
    spawn_blocking_invalidating_doctor("执行卸载线程异常", !dry_run, move || {
        core_uninstall_agent(&agent_id, remove_config, dry_run)
    })
    .await
}

#[tauri::command]
pub(crate) async fn check_guard_command(command: String) -> Result<GuardVerdict, String> {
    spawn_blocking_ok("检测护栏命令异常", move || evaluate_command(&command)).await
}

#[tauri::command]
pub(crate) async fn get_guard_status() -> Result<HookStatus, String> {
    spawn_blocking_ok("读取护栏状态异常", claude_hook_status).await
}

#[tauri::command]
pub(crate) async fn get_agent_hooks() -> Result<Vec<AgentHookInfo>, String> {
    spawn_blocking_ok("读取 Agent 钩子状态异常", list_agent_hooks).await
}

#[tauri::command]
pub(crate) async fn install_guard(dry_run: bool) -> Result<HookInstallResult, String> {
    spawn_blocking_invalidating_doctor("安装护栏钩子线程异常", !dry_run, move || {
        install_claude_hook(dry_run, None)
    })
    .await
}

#[tauri::command]
pub(crate) async fn uninstall_guard(dry_run: bool) -> Result<HookInstallResult, String> {
    spawn_blocking_invalidating_doctor("卸载护栏钩子线程异常", !dry_run, move || {
        uninstall_claude_hook(dry_run)
    })
    .await
}

#[tauri::command]
pub(crate) async fn install_hook_for_agent(
    agent_id: String,
    dry_run: bool,
) -> Result<HookInstallResult, String> {
    spawn_blocking_invalidating_doctor("安装护栏钩子线程异常", !dry_run, move || {
        install_agent_hook(&agent_id, dry_run, None)
    })
    .await
}

#[tauri::command]
pub(crate) async fn uninstall_hook_for_agent(
    agent_id: String,
    dry_run: bool,
) -> Result<HookInstallResult, String> {
    spawn_blocking_invalidating_doctor("卸载护栏钩子线程异常", !dry_run, move || {
        uninstall_agent_hook(&agent_id, dry_run)
    })
    .await
}

#[tauri::command]
pub(crate) async fn get_guard_rules() -> Result<Vec<GuardRuleInfo>, String> {
    spawn_blocking_ok("读取护栏规则异常", list_guard_rules).await
}

#[tauri::command]
pub(crate) async fn update_guard_rule_mode(
    rule_id: String,
    mode: String,
) -> Result<Vec<GuardRuleInfo>, String> {
    spawn_blocking_res("更新规则模式线程异常", move || {
        set_rule_mode(&rule_id, &mode)
    })
    .await
}

#[tauri::command]
pub(crate) async fn create_custom_guard_rule(
    name: String,
    pattern: String,
    decision: String,
    reason: String,
) -> Result<Vec<GuardRuleInfo>, String> {
    spawn_blocking_res("创建自定义规则线程异常", move || {
        add_custom_rule(&name, &pattern, &decision, &reason)
    })
    .await
}

#[tauri::command]
pub(crate) async fn remove_custom_guard_rule(rule_id: String) -> Result<Vec<GuardRuleInfo>, String> {
    spawn_blocking_res("删除自定义规则线程异常", move || {
        delete_custom_rule(&rule_id)
    })
    .await
}

#[tauri::command]
pub(crate) async fn get_guard_events(limit: usize) -> Result<Vec<GuardEvent>, String> {
    spawn_blocking_ok("读取护栏事件异常", move || {
        read_guard_events(limit.clamp(1, 100))
    })
    .await
}

#[tauri::command]
pub(crate) async fn fix_audit_permissions(target: String) -> Result<String, String> {
    spawn_blocking_invalidating_doctor("修复权限线程异常", true, move || {
        fix_file_permissions(&target)
    })
    .await
}

#[tauri::command]
pub(crate) async fn fix_audit_gitignore(repo_dir: String) -> Result<String, String> {
    spawn_blocking_res("修复 .gitignore 线程异常", move || {
        let dir = expand_trimmed_path(&repo_dir);
        fix_gitignore_env(&dir)
    })
    .await
}

#[tauri::command]
pub(crate) async fn get_local_agents() -> Result<Vec<DetectedAgent>, String> {
    spawn_blocking_ok("扫描本机 Agent 异常", discover_local_agents).await
}

#[tauri::command]
pub(crate) async fn get_cage_mcp_status() -> Result<CageMcpStatusOverview, String> {
    spawn_blocking_ok("读取 Cage MCP 状态异常", core_get_cage_mcp_status).await
}

#[tauri::command]
pub(crate) async fn register_cage_mcp(
    agent_id: String,
    dry_run: bool,
) -> Result<Vec<McpActionResult>, String> {
    spawn_blocking_invalidating_doctor("注册 Cage MCP 线程异常", !dry_run, move || {
        register_cage_mcp_multi(&agent_id, dry_run)
    })
    .await
}

#[tauri::command]
pub(crate) async fn audit_repo_trust_cmd(project_path: String) -> Result<RepoTrustReport, String> {
    spawn_blocking_res("仓库信任前体检异常", move || {
        let proj = expand_trimmed_path(&project_path);
        core_audit_repo_trust(&proj)
    })
    .await
}

#[tauri::command]
pub(crate) async fn scrub_repo_local_settings_cmd(
    project_path: String,
    dry_run: Option<bool>,
) -> Result<ScrubLocalSettingsResult, String> {
    spawn_blocking_res("清洗本地权限白名单异常", move || {
        let proj = expand_trimmed_path(&project_path);
        core_scrub_repo_local_settings(&proj, dry_run.unwrap_or(false))
    })
    .await
}

#[tauri::command]
pub(crate) async fn scan_skills_security_cmd() -> Result<SkillsSecurityReport, String> {
    spawn_blocking_ok("扫描技能安全异常", core_scan_skills_security).await
}

#[tauri::command]
pub(crate) async fn sync_skill_cross_agent(
    skill_name: String,
    targets: Vec<String>,
    dry_run: Option<bool>,
) -> Result<SkillSyncResult, String> {
    spawn_blocking_res("跨 Agent 同步技能异常", move || {
        core_sync_skill_to_agents(&skill_name, &targets, dry_run.unwrap_or(false))
    })
    .await
}

#[tauri::command]
pub(crate) async fn preview_sandbox_profile_cmd(
    profile: String,
    workspace: Option<String>,
    env_policy: Option<String>,
    allow_write: Option<Vec<String>>,
    pass_env: Option<Vec<String>>,
) -> Result<SandboxProfilePreview, String> {
    spawn_blocking_res(
        "生成沙箱配置预览异常",
        move || -> Result<SandboxProfilePreview, String> {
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
        },
    )
    .await
}

#[tauri::command]
pub(crate) async fn test_llm_config() -> Result<String, String> {
    spawn_blocking_res("LLM 测试线程异常", test_llm_connection).await
}

#[tauri::command]
pub(crate) fn get_llm_presets() -> Vec<LlmPresetDef> {
    builtin_presets()
}

#[tauri::command]
pub(crate) async fn discover_local_llm_sources() -> Result<Vec<LocalImportSource>, String> {
    spawn_blocking_ok("扫描本机模型源异常", || {
        let cfg = load_config();
        discover_local_sources(&cfg)
    })
    .await
}

#[tauri::command]
pub(crate) async fn import_local_llm_sources(
    picks: Vec<LocalImportPick>,
) -> Result<LocalImportResult, String> {
    spawn_blocking_res(
        "导入本机模型源失败",
        move || -> cage_core::Result<LocalImportResult> {
            let mut res = import_local_sources(&picks)?;
            res.config = res.config.masked_for_output();
            Ok(res)
        },
    )
    .await
}

fn restore_provider_secrets(provider: &mut LlmProviderConfig) -> Result<(), String> {
    let disk = load_config();
    if let Some(orig) = disk.llm_hub.providers.iter().find(|p| p.id == provider.id) {
        provider
            .try_restore_masked_secrets_from(orig)
            .map_err(|err| err.to_string())?;
    }
    Ok(())
}

fn resolve_optional_cwd(cwd: Option<String>) -> Option<PathBuf> {
    cwd.as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(expand_tilde_path)
}

#[tauri::command]
pub(crate) async fn fetch_llm_models(
    mut provider: LlmProviderConfig,
) -> Result<LlmFetchModelsResult, String> {
    spawn_blocking_res("拉取模型列表失败", move || {
        restore_provider_secrets(&mut provider)?;
        Ok::<_, String>(fetch_provider_models(&provider))
    })
    .await
}

#[tauri::command]
pub(crate) async fn test_llm_provider(
    mut provider: LlmProviderConfig,
    model_id: Option<String>,
) -> Result<LlmTestResult, String> {
    spawn_blocking_res("连通测试失败", move || {
        restore_provider_secrets(&mut provider)?;
        Ok::<_, String>(test_provider_model(&provider, model_id.as_deref()))
    })
    .await
}

#[tauri::command]
pub(crate) async fn probe_mcp_servers(cwd: Option<String>) -> Result<McpSecurityReport, String> {
    spawn_blocking_ok("探测 MCP 安全状态异常", move || {
        let cwd_pb = resolve_optional_cwd(cwd);
        let pin_path = default_pin_store_path();
        probe_all_mcp_servers_with_options(
            cwd_pb.as_deref(),
            Duration::from_secs(5),
            pin_path.as_deref(),
        )
    })
    .await
}

#[tauri::command]
pub(crate) async fn pin_mcp_server(
    source: String,
    server_name: String,
    cwd: Option<String>,
) -> Result<McpPinRecord, String> {
    spawn_blocking_invalidating_doctor("锁定 MCP 工具签名异常", true, move || {
        let cwd_pb = resolve_optional_cwd(cwd);
        let pin_path = default_pin_store_path();
        pin_mcp_server_with_options(
            &source,
            &server_name,
            cwd_pb.as_deref(),
            Duration::from_secs(5),
            pin_path.as_deref(),
        )
    })
    .await
}

#[tauri::command]
pub(crate) async fn unpin_mcp_server(
    source: String,
    server_name: String,
    cwd: Option<String>,
) -> Result<bool, String> {
    spawn_blocking_invalidating_doctor("解除 MCP 工具锁定失败", true, move || {
        let cwd_pb = resolve_optional_cwd(cwd);
        let pin_path = default_pin_store_path();
        core_unpin_mcp_server_with_options(
            &source,
            &server_name,
            cwd_pb.as_deref(),
            pin_path.as_deref(),
        )
    })
    .await
}

#[tauri::command]
pub(crate) async fn auto_fix_audit_finding(id: String, target: String) -> Result<String, String> {
    spawn_blocking_invalidating_doctor("自动修复审计项异常", true, move || {
        fix_audit_finding(id.trim(), target.trim())
    })
    .await
}

#[tauri::command]
pub(crate) async fn scan_staged_secrets_cmd(
    project_path: String,
    base_ref: Option<String>,
) -> Result<StagedSecretsReport, String> {
    spawn_blocking_res("扫描暂存区密钥线程异常", move || {
        let proj = expand_trimmed_path(&project_path);
        core_scan_git_diff_secrets(&proj, true, base_ref.as_deref())
    })
    .await
}

#[tauri::command]
pub(crate) async fn run_pre_commit_gate_cmd(
    project_path: String,
    fail_on_broken_memory: bool,
) -> Result<PreCommitGateReport, String> {
    spawn_blocking_res("执行提交门禁线程异常", move || {
        let proj = expand_trimmed_path(&project_path);
        core_run_pre_commit_gate(&proj, fail_on_broken_memory)
    })
    .await
}

#[tauri::command]
pub(crate) async fn get_pre_commit_hook_status_cmd(
    project_path: String,
) -> Result<MemoryGitHookStatus, String> {
    spawn_blocking_res("读取提交门禁状态异常", move || {
        let proj = expand_trimmed_path(&project_path);
        core_get_pre_commit_git_hook_status(&proj)
    })
    .await
}

#[tauri::command]
pub(crate) async fn install_pre_commit_hook_cmd(
    project_path: String,
    fail_on_broken_memory: bool,
    dry_run: bool,
) -> Result<MemoryGitHookResult, String> {
    spawn_blocking_res("安装提交门禁钩子异常", move || {
        let proj = expand_trimmed_path(&project_path);
        core_install_pre_commit_git_hook(&proj, fail_on_broken_memory, dry_run)
    })
    .await
}

#[tauri::command]
pub(crate) async fn uninstall_pre_commit_hook_cmd(
    project_path: String,
) -> Result<MemoryGitHookResult, String> {
    spawn_blocking_res("卸载提交门禁钩子异常", move || {
        let proj = expand_trimmed_path(&project_path);
        core_uninstall_pre_commit_git_hook(&proj)
    })
    .await
}

#[tauri::command]
pub(crate) async fn get_mcp_gateway_status_cmd(
    source_filter: Option<String>,
) -> Result<McpGatewayStatus, String> {
    spawn_blocking_ok("读取 MCP 网关状态异常", move || {
        core_get_mcp_gateway_status(source_filter.as_deref())
    })
    .await
}

#[tauri::command]
pub(crate) async fn refresh_mcp_gateway_catalog_cmd(
    source_filter: Option<String>,
) -> Result<McpGatewayStatus, String> {
    spawn_blocking_res("刷新 MCP 网关目录异常", move || {
        core_refresh_gateway_catalog(source_filter.as_deref(), Duration::from_secs(6))
    })
    .await
}

#[tauri::command]
pub(crate) async fn get_tool_trace_cmd(
    hours: Option<u32>,
    limit: Option<usize>,
) -> Result<ToolTraceReport, String> {
    spawn_blocking_ok("读取工具追踪异常", move || {
        core_summarize_tool_traces(hours.unwrap_or(24), limit.unwrap_or(40))
    })
    .await
}

#[tauri::command]
pub(crate) async fn run_doctor_cmd(fix: bool) -> Result<DoctorReport, String> {
    let approval_online = Some(APPROVAL_LISTENER_ONLINE.load(Ordering::Relaxed));
    spawn_blocking_ok("执行系统体检异常", move || {
        if fix {
            cage_core::doctor::run_doctor_with_options(true, approval_online)
        } else {
            cage_core::doctor::run_doctor_cached(Duration::ZERO, approval_online)
        }
    })
    .await
}

#[tauri::command]
pub(crate) async fn analyze_context_diet_cmd(
    project_path: String,
    agent: Option<String>,
) -> Result<ContextDietReport, String> {
    spawn_blocking_res("分析上下文瘦身异常", move || {
        let proj = expand_trimmed_path(&project_path);
        core_analyze_context_diet_for_agent(&proj, agent.as_deref())
    })
    .await
}

#[tauri::command]
pub(crate) async fn apply_claudeignore_diet_cmd(
    project_path: String,
    patterns: Vec<String>,
    dry_run: bool,
) -> Result<ClaudeIgnoreApplyResult, String> {
    spawn_blocking_res("更新 .claudeignore 异常", move || {
        let proj = expand_trimmed_path(&project_path);
        core_apply_claudeignore_diet(&proj, &patterns, dry_run)
    })
    .await
}

#[tauri::command]
pub(crate) async fn inspect_repo_policy_cmd(project_path: String) -> Result<RepoPolicyReport, String> {
    spawn_blocking_res("检查仓级策略异常", move || {
        let proj = expand_trimmed_path(&project_path);
        core_inspect_repo_policy(&proj)
    })
    .await
}

#[tauri::command]
pub(crate) async fn init_repo_policy_cmd(
    project_path: String,
    preset: String,
    force: bool,
    auto_trust: bool,
) -> Result<RepoPolicyReport, String> {
    spawn_blocking_invalidating_doctor("初始化仓级策略异常", true, move || {
        let proj = expand_trimmed_path(&project_path);
        core_init_repo_policy(&proj, &preset, force, auto_trust)
    })
    .await
}

#[tauri::command]
pub(crate) async fn write_repo_policy_cmd(
    project_path: String,
    spec: RepoPolicySpec,
    force: bool,
    auto_trust: bool,
) -> Result<RepoPolicyReport, String> {
    spawn_blocking_invalidating_doctor("保存仓级策略异常", true, move || {
        let proj = expand_trimmed_path(&project_path);
        core_write_repo_policy_spec(&proj, &spec, force, auto_trust)
    })
    .await
}

#[tauri::command]
pub(crate) async fn trust_repo_policy_cmd(
    project_path: String,
    force: bool,
) -> Result<RepoPolicyReport, String> {
    spawn_blocking_invalidating_doctor("信任仓级策略异常", true, move || {
        let proj = expand_trimmed_path(&project_path);
        core_trust_repo_policy(&proj, force)
    })
    .await
}

#[tauri::command]
pub(crate) async fn revoke_repo_policy_cmd(project_path: String) -> Result<RepoPolicyReport, String> {
    spawn_blocking_invalidating_doctor("撤销仓级策略信任异常", true, move || {
        let proj = expand_trimmed_path(&project_path);
        core_revoke_repo_policy(&proj)
    })
    .await
}

#[tauri::command]
pub(crate) async fn check_repo_policy_cmd(
    project_path: String,
    cmd: Option<String>,
    write_path: Option<String>,
    mcp_call: Option<String>,
) -> Result<cage_core::policy::PolicyCheckReport, String> {
    spawn_blocking_res("模拟仓级策略检查异常", move || {
        let proj = expand_trimmed_path(&project_path);
        let expanded_write = write_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(expand_trimmed_path);
        cage_core::policy::evaluate_policy_check(
            &proj,
            cmd.as_deref(),
            expanded_write.as_deref(),
            mcp_call.as_deref(),
        )
    })
    .await
}

#[tauri::command]
pub(crate) async fn reset_tool_trace_loop_cmd(cwd: Option<String>) -> Result<bool, String> {
    spawn_blocking_invalidating_doctor("重置死循环熔断异常", true, move || {
        let expanded_cwd = cwd
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(expand_trimmed_path);
        cage_core::trace::record_loop_reset_marker(expanded_cwd.as_deref(), None)?;
        Ok::<bool, cage_core::CageError>(true)
    })
    .await
}

#[tauri::command]
pub(crate) async fn register_mcp_gateway_cmd(
    agent_id: String,
    dry_run: bool,
) -> Result<Vec<McpActionResult>, String> {
    spawn_blocking_invalidating_doctor("接入 MCP 网关线程异常", !dry_run, move || {
        core_register_gateway_multi(&agent_id, dry_run)
    })
    .await
}

#[tauri::command]
pub(crate) async fn get_mcp_gateway_clients_status_cmd() -> Result<CageMcpStatusOverview, String> {
    spawn_blocking_ok("读取 MCP 网关接入状态异常", core_get_mcp_gateway_clients_status).await
}

#[tauri::command]
pub(crate) async fn migrate_mcp_gateway_cmd(
    agent_id: String,
    dry_run: bool,
    rollback: bool,
) -> Result<cage_core::mcp_gateway::GatewayMigrateResult, String> {
    spawn_blocking_invalidating_doctor("迁移 MCP 网关线程异常", !dry_run, move || {
        cage_core::mcp_gateway::migrate_client_to_gateway(&agent_id, dry_run, rollback)
    })
    .await
}

#[tauri::command]
pub(crate) async fn diff_mcp_pin_cmd(
    server_name: String,
    source_id: Option<String>,
    cwd: Option<String>,
) -> Result<cage_core::mcp_security::McpPinDiffReport, String> {
    spawn_blocking_res("对比 MCP 指纹差异线程异常", move || {
        let cwd_pb = cwd
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| PathBuf::from(expand_trimmed_path(s)));
        cage_core::mcp_security::diff_mcp_pin_with_options(
            &server_name,
            source_id.as_deref(),
            cwd_pb.as_deref(),
            Duration::from_secs(6),
        )
    })
    .await
}

