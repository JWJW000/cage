use super::{
    acquire_gateway_catalog_lock, default_gateway_catalog_path, default_gateway_vault_path,
    load_gateway_catalog_at, load_gateway_vault_at, save_gateway_catalog_at, GatewayCatalogServer,
    GatewayCatalogTool, GatewayServerSummary, McpGatewayStatus, GATEWAY_META_TOKENS_EST,
};
use crate::audit::Severity;
use crate::guard::{redact_secrets_in_text, scan_secret_dlp_hits, DlpMatch};
use crate::mcp::{list_mcp_server_specs_in, McpServerSpec};
use crate::mcp_security::{
    default_pin_store_path, estimate_text_tokens, measure_probe_tokens,
    probe_mcp_server_with_timeout, McpPinStatus, McpProbeResult,
};
use crate::mcp_server::mcp_tool_definitions;
use crate::{CageError, Result};
use chrono::Utc;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub(crate) fn is_self_gateway_spec(spec: &McpServerSpec) -> bool {
    let lower_name = spec.name.trim().to_ascii_lowercase();
    if matches!(lower_name.as_str(), "cage-gateway" | "cage_gateway" | "cage-mcp-gateway") {
        return true;
    }
    let cmd_line = format!("{} {}", spec.command.as_deref().unwrap_or(""), spec.args.join(" "))
        .to_ascii_lowercase();
    cmd_line.contains("mcp gateway")
}

fn canonical_scope_opt(scope: Option<&str>) -> Option<String> {
    let s = scope.map(str::trim).filter(|s| !s.is_empty())?;
    let p = Path::new(s);
    let canon = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    Some(canon.display().to_string())
}

pub(super) fn catalog_server_matches_spec(srv: &GatewayCatalogServer, spec: &McpServerSpec) -> bool {
    if !spec.source_id.eq_ignore_ascii_case(&srv.source_id) {
        return false;
    }
    if is_project_scoped_source_id(&spec.source_id)
        || spec.project_path.is_some()
        || srv.scope_path.is_some()
    {
        return canonical_scope_opt(spec.project_path.as_deref())
            == canonical_scope_opt(srv.scope_path.as_deref());
    }
    true
}

fn is_project_scoped_source_id(source_id: &str) -> bool {
    matches!(
        source_id.trim().to_ascii_lowercase().as_str(),
        "project-mcp" | "claude-project"
    )
}

fn project_mcp_is_trusted(spec: &McpServerSpec, cwd: Option<&Path>) -> bool {
    let Some(dir) = spec
        .project_path
        .as_deref()
        .map(Path::new)
        .or(cwd)
    else {
        return false;
    };
    crate::policy::inspect_repo_policy(&dir.display().to_string())
        .map(|r| r.exists && r.trust_state == "trusted" && r.parse_error.is_none())
        .unwrap_or(false)
}

pub(super) fn source_priority(source_id: &str) -> u8 {
    match source_id.to_ascii_lowercase().as_str() {
        "vault" => 0,
        "claude-user" | "claude" => 1,
        "codex" => 2,
        "cursor" => 3,
        "opencode" => 4,
        "antigravity" => 5,
        "claude-desktop" => 6,
        "gemini" => 7,
        "claude-project" => 10,
        "project-mcp" => 11,
        _ => 8,
    }
}

pub(crate) fn collect_upstream_specs(
    home: Option<&Path>,
    cwd: Option<&Path>,
    source_filter: Option<&str>,
) -> Vec<McpServerSpec> {
    let norm_src = source_filter
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "all");

    let mut tagged: Vec<(u8, McpServerSpec)> = Vec::new();

    let vault_path = home
        .map(|h| h.join(".config/cage/gateway-upstreams.json"))
        .or_else(default_gateway_vault_path);
    if let Some(vp) = vault_path {
        let vault = load_gateway_vault_at(&vp);
        for (_, mut s) in vault.upstreams {
            s.enabled = true;
            if is_self_gateway_spec(&s) || s.name.eq_ignore_ascii_case("cage") {
                continue;
            }
            if let Some(ref f) = norm_src {
                if !s.source_id.to_ascii_lowercase().contains(f) && f != "vault" {
                    continue;
                }
            }
            tagged.push((0, s));
        }
    }

    for s in list_mcp_server_specs_in(home, cwd) {
        if !s.enabled || is_self_gateway_spec(&s) {
            continue;
        }
        let cmd_line = format!("{} {}", s.command.as_deref().unwrap_or(""), s.args.join(" "))
            .to_ascii_lowercase();
        if s.name.eq_ignore_ascii_case("cage") && cmd_line.contains("mcp serve") {
            continue;
        }
        if is_project_scoped_source_id(&s.source_id) && !project_mcp_is_trusted(&s, cwd) {
            continue;
        }
        if let Some(ref f) = norm_src {
            if !s.source_id.to_ascii_lowercase().contains(f) {
                continue;
            }
        }
        let prio = source_priority(&s.source_id);
        tagged.push((prio, s));
    }

    tagged.sort_by(|(pa, a), (pb, b)| pa.cmp(pb).then(a.name.cmp(&b.name)));

    let mut seen_names: HashSet<String> = HashSet::new();
    let mut deduped = Vec::new();
    for (_, s) in tagged {
        let key = s.name.to_ascii_lowercase();
        if key == "cage" {
            continue;
        }
        if seen_names.insert(key) {
            deduped.push(s);
        }
    }
    deduped
}

pub(super) fn builtin_cage_catalog_server() -> GatewayCatalogServer {
    let raw_tools = mcp_tool_definitions();
    let mut tools = Vec::new();
    let mut est_tokens = 120u32;
    if let Some(arr) = raw_tools.as_array() {
        for item in arr {
            let name = item
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let desc = item
                .get("description")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let schema = item
                .get("inputSchema")
                .cloned()
                .unwrap_or_else(|| json!({"type":"object"}));
            est_tokens = est_tokens
                .saturating_add(estimate_text_tokens(&name))
                .saturating_add(estimate_text_tokens(&desc))
                .saturating_add(estimate_text_tokens(&schema.to_string()));
            tools.push(GatewayCatalogTool {
                name,
                description: desc,
                input_schema: schema,
                has_critical_poisoning: false,
            });
        }
    }
    GatewayCatalogServer {
        server_name: "cage".into(),
        source_id: "builtin".into(),
        source_label: "Cage Built-in".into(),
        scope_path: None,
        transport: "in-process".into(),
        instructions: Some(
            "Built-in Cage architecture graph, verified project memory, diff impact, worktree collisions, and past-session search.".into(),
        ),
        has_critical_instructions_poisoning: false,
        tools,
        estimated_tokens: est_tokens,
        schema_bundle_sha256: "builtin".into(),
        updated_at: Utc::now(),
    }
}

fn synthetic_secret_context_prefix(key: &str) -> Option<String> {
    let norm = key.trim().to_ascii_lowercase().replace('-', "_");
    if norm.contains("password")
        || norm.contains("passwd")
        || norm == "pwd"
        || norm.ends_with("_pwd")
    {
        return Some("DB_PASSWORD=".to_string()); // cage-allow-secret
    }
    if [
        "credential",
        "secret",
        "api_key",
        "apikey",
        "authorization",
        "private_key",
        "access_key",
    ]
    .iter()
    .any(|kw| norm.contains(kw))
    {
        return Some("api_key=".to_string());
    }
    if norm.contains("token") && !norm.ends_with("tokens") {
        return Some("access_token=".to_string());
    }
    None
}

pub(super) fn scan_json_value_dlp_hits(val: &Value, serialized: &str) -> Vec<DlpMatch> {
    const MAX_STRUCT_DEPTH: usize = 128;
    const MAX_JSON_PARSE_DEPTH: usize = 4;
    let mut hits = scan_secret_dlp_hits(serialized);
    let coalesced_ser = crate::guard::coalesce_shell_continuations_and_quotes(serialized);
    if coalesced_ser != serialized {
        hits.extend(scan_secret_dlp_hits(&coalesced_ser));
    }
    fn walk(
        v: &Value,
        parent_key: Option<&str>,
        struct_depth: usize,
        json_parse_depth: usize,
        out: &mut Vec<DlpMatch>,
    ) {
        if struct_depth > MAX_STRUCT_DEPTH {
            out.push(DlpMatch {
                rule_id: "CAGE-012".into(),
                label: "Deeply Nested Payload".into(),
                masked_preview: "[REDACTED:MAX_DEPTH]".into(),
                start: 0,
                end: 0,
            });
            return;
        }
        match v {
            Value::String(s) => {
                out.extend(scan_secret_dlp_hits(s));
                let coalesced = crate::guard::coalesce_shell_continuations_and_quotes(s);
                if coalesced != *s {
                    out.extend(scan_secret_dlp_hits(&coalesced));
                }
                if let Some(prefix) = parent_key.and_then(synthetic_secret_context_prefix) {
                    out.extend(scan_secret_dlp_hits(&format!("{prefix}{s}")));
                    if coalesced != *s {
                        out.extend(scan_secret_dlp_hits(&format!("{prefix}{coalesced}")));
                    }
                }
                if s.len() <= 256 * 1024 {
                    let trimmed = s.trim();
                    if (trimmed.starts_with('{') && trimmed.ends_with('}'))
                        || (trimmed.starts_with('[') && trimmed.ends_with(']'))
                    {
                        if let Ok(nested) = serde_json::from_str::<Value>(trimmed) {
                            if json_parse_depth < MAX_JSON_PARSE_DEPTH {
                                walk(
                                    &nested,
                                    parent_key,
                                    struct_depth + 1,
                                    json_parse_depth + 1,
                                    out,
                                );
                            } else {
                                out.push(DlpMatch {
                                    rule_id: "CAGE-012".into(),
                                    label: "Deeply Nested JSON String".into(),
                                    masked_preview: "[REDACTED:MAX_DEPTH]".into(),
                                    start: 0,
                                    end: 0,
                                });
                            }
                        }
                    }
                }
            }
            Value::Array(arr) => {
                for item in arr {
                    walk(item, parent_key, struct_depth + 1, json_parse_depth, out);
                }
            }
            Value::Object(map) => {
                for (k, child) in map {
                    out.extend(scan_secret_dlp_hits(k));
                    walk(
                        child,
                        Some(k.as_str()),
                        struct_depth + 1,
                        json_parse_depth,
                        out,
                    );
                }
            }
            _ => {}
        }
    }
    walk(val, None, 0, 0, &mut hits);
    let mut seen: HashSet<(String, String)> = HashSet::new();
    hits.retain(|h| seen.insert((h.rule_id.clone(), h.masked_preview.clone())));
    hits
}

pub(super) fn redact_json_value_in_place(val: &mut Value) {
    const MAX_STRUCT_DEPTH: usize = 128;
    const MAX_JSON_PARSE_DEPTH: usize = 4;
    fn redact_inner(
        v: &mut Value,
        parent_key: Option<&str>,
        struct_depth: usize,
        json_parse_depth: usize,
    ) {
        if struct_depth > MAX_STRUCT_DEPTH {
            *v = Value::String("[REDACTED:MAX_DEPTH]".into());
            return;
        }
        match v {
            Value::String(s) => {
                let mut redacted = redact_secrets_in_text(s);
                let coalesced = crate::guard::coalesce_shell_continuations_and_quotes(&redacted);
                if coalesced != redacted && !scan_secret_dlp_hits(&coalesced).is_empty() {
                    redacted = redact_secrets_in_text(&coalesced);
                }
                if redacted.len() <= 256 * 1024 {
                    let trimmed = redacted.trim();
                    if (trimmed.starts_with('{') && trimmed.ends_with('}'))
                        || (trimmed.starts_with('[') && trimmed.ends_with(']'))
                    {
                        if let Ok(mut parsed) = serde_json::from_str::<Value>(trimmed) {
                            if json_parse_depth < MAX_JSON_PARSE_DEPTH {
                                let before = parsed.clone();
                                redact_inner(
                                    &mut parsed,
                                    parent_key,
                                    struct_depth + 1,
                                    json_parse_depth + 1,
                                );
                                if parsed != before {
                                    if let Ok(serialized) = serde_json::to_string(&parsed) {
                                        redacted = serialized;
                                    }
                                }
                            } else {
                                redacted = "[REDACTED:MAX_DEPTH]".into();
                            }
                        }
                    }
                }
                if let Some(prefix) = parent_key.and_then(synthetic_secret_context_prefix) {
                    let ctx = format!("{prefix}{redacted}");
                    let red_ctx = redact_secrets_in_text(&ctx);
                    if red_ctx != ctx {
                        if let Some(rest) = red_ctx.strip_prefix(&prefix) {
                            redacted = rest.to_string();
                        } else {
                            redacted = "[REDACTED]".to_string();
                        }
                    } else {
                        let coalesced_val =
                            crate::guard::coalesce_shell_continuations_and_quotes(&redacted);
                        if coalesced_val != redacted {
                            let c_ctx = format!("{prefix}{coalesced_val}");
                            let c_red = redact_secrets_in_text(&c_ctx);
                            if c_red != c_ctx {
                                redacted = c_red
                                    .strip_prefix(&prefix)
                                    .map(|r| r.to_string())
                                    .unwrap_or_else(|| "[REDACTED]".to_string());
                            }
                        }
                    }
                }
                *s = redacted;
            }
            Value::Array(arr) => {
                for item in arr {
                    redact_inner(item, parent_key, struct_depth + 1, json_parse_depth);
                }
            }
            Value::Object(map) => {
                let needs_key_redaction = map
                    .keys()
                    .any(|k| redact_secrets_in_text(k) != *k);
                if needs_key_redaction {
                    let old = std::mem::take(map);
                    for (k, mut child) in old {
                        let red_k = redact_secrets_in_text(&k);
                        redact_inner(&mut child, Some(&k), struct_depth + 1, json_parse_depth);
                        map.insert(red_k, child);
                    }
                } else {
                    for (k, child) in map.iter_mut() {
                        redact_inner(child, Some(k.as_str()), struct_depth + 1, json_parse_depth);
                    }
                }
            }
            _ => {}
        }
    }
    redact_inner(val, None, 0, 0);
}

pub(super) fn catalog_server_from_probe(probe: &McpProbeResult) -> GatewayCatalogServer {
    let tools: Vec<GatewayCatalogTool> = probe
        .tools
        .iter()
        .map(|t| {
            let schema = serde_json::from_str::<Value>(&t.input_schema_json)
                .unwrap_or_else(|_| json!({"type":"object"}));
            let has_crit = t
                .risk_findings
                .iter()
                .any(|f| f.severity == Severity::Critical);
            GatewayCatalogTool {
                name: t.name.clone(),
                description: t.description.clone(),
                input_schema: schema,
                has_critical_poisoning: has_crit,
            }
        })
        .collect();
    let instr_crit = probe
        .instructions_risk_findings
        .iter()
        .any(|f| f.severity == Severity::Critical);
    GatewayCatalogServer {
        server_name: probe.server_name.clone(),
        source_id: probe.source_id.clone(),
        source_label: probe.source.clone(),
        scope_path: probe.scope_path.clone(),
        transport: probe.transport.clone(),
        instructions: probe.instructions.clone(),
        has_critical_instructions_poisoning: instr_crit,
        tools,
        estimated_tokens: measure_probe_tokens(probe),
        schema_bundle_sha256: probe.schema_bundle_sha256.clone(),
        updated_at: Utc::now(),
    }
}

/// Probe enabled upstream servers in parallel and persist the cold gateway catalog cache.
pub fn refresh_gateway_catalog(
    source_filter: Option<&str>,
    timeout: Duration,
) -> Result<McpGatewayStatus> {
    let home = dirs::home_dir();
    let cwd = std::env::current_dir().ok();
    let catalog_path = default_gateway_catalog_path()
        .ok_or_else(|| CageError::NotFound("无法定位用户主目录".into()))?;
    let pin_path = default_pin_store_path();
    refresh_gateway_catalog_in(
        home.as_deref(),
        cwd.as_deref(),
        source_filter,
        timeout,
        &catalog_path,
        pin_path.as_deref(),
    )
}

pub(crate) fn refresh_gateway_catalog_in(
    home: Option<&Path>,
    cwd: Option<&Path>,
    source_filter: Option<&str>,
    timeout: Duration,
    catalog_path: &Path,
    pin_store_path: Option<&Path>,
) -> Result<McpGatewayStatus> {
    let specs = collect_upstream_specs(home, cwd, source_filter);
    let probes: Vec<McpProbeResult> = std::thread::scope(|s| {
        let handles: Vec<_> = specs
            .iter()
            .map(|spec| {
                s.spawn(move || probe_mcp_server_with_timeout(spec, timeout, pin_store_path))
            })
            .collect();
        handles
            .into_iter()
            .filter_map(|h| h.join().ok())
            .collect()
    });

    {
        let _lock = acquire_gateway_catalog_lock(catalog_path)?;
        let mut store = load_gateway_catalog_at(catalog_path);
        store.servers.remove("cage");
        for p in &probes {
            let key = p.server_name.to_ascii_lowercase();
            if matches!(
                p.pin_status,
                McpPinStatus::Tampered { .. } | McpPinStatus::PinStoreCorrupted { .. }
            ) {
                store.servers.remove(&key);
                continue;
            }
            if p.reachable {
                let entry = catalog_server_from_probe(p);
                store.servers.insert(key, entry);
            }
        }
        store.updated_at = Some(Utc::now());
        save_gateway_catalog_at(catalog_path, &store)?;
    }

    Ok(compute_gateway_status_in(
        home,
        cwd,
        source_filter,
        catalog_path,
    ))
}

/// Inspect current MCP Gateway status, token compression savings, and copyable client configs.
pub fn get_mcp_gateway_status(source_filter: Option<&str>) -> McpGatewayStatus {
    let home = dirs::home_dir();
    let cwd = std::env::current_dir().ok();
    let catalog_path = default_gateway_catalog_path()
        .unwrap_or_else(|| PathBuf::from("/tmp/cage-mcp-gateway-catalog.json"));
    compute_gateway_status_in(home.as_deref(), cwd.as_deref(), source_filter, &catalog_path)
}

pub(crate) fn compute_gateway_status_in(
    home: Option<&Path>,
    cwd: Option<&Path>,
    source_filter: Option<&str>,
    catalog_path: &Path,
) -> McpGatewayStatus {
    let specs = collect_upstream_specs(home, cwd, source_filter);
    let store = load_gateway_catalog_at(catalog_path);
    let builtin = builtin_cage_catalog_server();

    let mut servers = Vec::new();
    let mut total_tools = builtin.tools.len();
    let mut raw_tokens = builtin.estimated_tokens;
    let mut cached_count = 1usize;

    servers.push(GatewayServerSummary {
        server_name: builtin.server_name,
        source_id: builtin.source_id,
        transport: builtin.transport,
        tool_count: builtin.tools.len(),
        estimated_tokens: builtin.estimated_tokens,
        cached: true,
        builtin: true,
    });

    for spec in &specs {
        let key = spec.name.to_ascii_lowercase();
        if let Some(c) = store
            .servers
            .get(&key)
            .filter(|c| catalog_server_matches_spec(c, spec))
        {
            cached_count += 1;
            total_tools += c.tools.len();
            raw_tokens = raw_tokens.saturating_add(c.estimated_tokens);
            servers.push(GatewayServerSummary {
                server_name: spec.name.clone(),
                source_id: spec.source_id.clone(),
                transport: spec.transport.clone(),
                tool_count: c.tools.len(),
                estimated_tokens: c.estimated_tokens,
                cached: true,
                builtin: false,
            });
        } else {
            let est = 2_200u32;
            raw_tokens = raw_tokens.saturating_add(est);
            servers.push(GatewayServerSummary {
                server_name: spec.name.clone(),
                source_id: spec.source_id.clone(),
                transport: spec.transport.clone(),
                tool_count: 0,
                estimated_tokens: est,
                cached: false,
                builtin: false,
            });
        }
    }

    let token_savings_pct = if raw_tokens > GATEWAY_META_TOKENS_EST {
        (((raw_tokens - GATEWAY_META_TOKENS_EST) as u64 * 100) / raw_tokens as u64).min(99) as u8
    } else {
        0
    };

    let cli_bin = crate::guard::resolve_cage_cli_bin()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "cage".to_string());
    let cli_command = format!("{cli_bin} mcp gateway");
    let claude_mcp_snippet = serde_json::to_string_pretty(&json!({
        "mcpServers": {
            "cage-gateway": {
                "command": cli_bin,
                "args": ["mcp", "gateway"]
            }
        }
    }))
    .unwrap_or_default();
    let codex_toml_snippet = format!(
        "[mcp_servers.cage-gateway]\ncommand = \"{cli_bin}\"\nargs = [\"mcp\", \"gateway\"]\n"
    );

    let targets = crate::mcp::get_named_mcp_status_in(home, "cage-gateway").targets;
    let vault_path = home
        .map(|h| h.join(".config/cage/gateway-upstreams.json"))
        .or_else(default_gateway_vault_path);
    let vault_server_count = vault_path
        .as_deref()
        .map(|p| load_gateway_vault_at(p).upstreams.len())
        .unwrap_or(0);

    let registered_agent_ids: HashSet<String> = targets
        .iter()
        .filter(|t| t.registered && t.enabled)
        .map(|t| t.agent_id.to_ascii_lowercase())
        .collect();
    let mut duplicate_direct_servers: Vec<String> = Vec::new();
    if !registered_agent_ids.is_empty() {
        for s in list_mcp_server_specs_in(home, None) {
            if !s.enabled || is_self_gateway_spec(&s) || s.name.eq_ignore_ascii_case("cage") {
                continue;
            }
            let src = s.source_id.to_ascii_lowercase();
            if registered_agent_ids.contains(&src) {
                let label = format!("{}::{}", s.source_id, s.name);
                if !duplicate_direct_servers.contains(&label) {
                    duplicate_direct_servers.push(label);
                }
            }
        }
        duplicate_direct_servers.sort();
    }

    McpGatewayStatus {
        catalog_path: catalog_path.display().to_string(),
        catalog_updated_at: store.updated_at.map(|d| d.to_rfc3339()),
        upstream_server_count: servers.len(),
        cached_server_count: cached_count,
        total_upstream_tools: total_tools,
        raw_upfront_tokens: raw_tokens,
        gateway_meta_tokens: GATEWAY_META_TOKENS_EST,
        token_savings_pct,
        cli_command,
        claude_mcp_snippet,
        codex_toml_snippet,
        servers,
        targets,
        vault_server_count,
        duplicate_direct_servers,
    }
}

