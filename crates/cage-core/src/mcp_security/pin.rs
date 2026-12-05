use super::*;

/// Count how many MCP servers currently have SHA-256 schema pins stored on disk.
pub fn count_pinned_mcp_servers() -> usize {
    let Some(path) = default_pin_store_path() else {
        return 0;
    };
    try_load_pin_store_at(&path)
        .map(|s| s.pins.len())
        .unwrap_or(0)
}

const MAX_PIN_STORE_BYTES: usize = 4 * 1024 * 1024;

fn encode_pin_key_component(raw: &str) -> String {
    if !raw.bytes().any(|b| matches!(b, b'%' | b'@' | b':')) {
        return raw.to_string();
    }
    let mut out = String::with_capacity(raw.len() + 8);
    for ch in raw.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '@' => out.push_str("%40"),
            ':' => out.push_str("%3A"),
            _ => out.push(ch),
        }
    }
    out
}

fn pin_key(source_id: &str, server_name: &str) -> String {
    format!(
        "{}::{}",
        encode_pin_key_component(source_id),
        encode_pin_key_component(server_name)
    )
}

fn legacy_pin_key(source_id: &str, server_name: &str) -> String {
    format!("{source_id}::{server_name}")
}

pub(super) fn is_project_scoped_source(source_id: &str) -> bool {
    matches!(
        normalize_mcp_source_id(source_id).as_str(),
        "project-mcp" | "claude-project"
    )
}

pub(super) fn canonical_scope_opt(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() {
        return None;
    }
    let p = Path::new(trimmed);
    let canon = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    Some(canon.display().to_string())
}

fn scoped_pin_key(source_id: &str, scope_path: Option<&str>, server_name: &str) -> String {
    if is_project_scoped_source(source_id) {
        if let Some(sc) = canonical_scope_opt(scope_path) {
            return format!(
                "{}@{}::{}",
                encode_pin_key_component(source_id),
                encode_pin_key_component(&sc),
                encode_pin_key_component(server_name)
            );
        }
    }
    pin_key(source_id, server_name)
}

fn legacy_scoped_pin_key(source_id: &str, scope_path: Option<&str>, server_name: &str) -> String {
    if is_project_scoped_source(source_id) {
        if let Some(sc) = canonical_scope_opt(scope_path) {
            return format!("{source_id}@{sc}::{server_name}");
        }
    }
    legacy_pin_key(source_id, server_name)
}


struct PinStoreLockGuard {
    #[cfg(unix)]
    _file: fs::File,
}

fn acquire_pin_store_lock(store_path: &Path) -> Result<PinStoreLockGuard> {
    let lock_path = store_path.with_file_name("mcp-pins.lock");
    crate::system::ensure_non_symlink_parent_dirs(&lock_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::io::AsRawFd;
        if let Ok(meta) = fs::symlink_metadata(&lock_path) {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(CageError::SafetyBlocked(format!(
                    "MCP pin lock at {} is a symlink or non-regular file",
                    lock_path.display()
                )));
            }
        }
        let lf = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&lock_path)?;
        if !lf.metadata()?.is_file() {
            return Err(CageError::SafetyBlocked(format!(
                "MCP pin lock at {} is not a regular file",
                lock_path.display()
            )));
        }
        loop {
            let rc = unsafe { libc::flock(lf.as_raw_fd(), libc::LOCK_EX) };
            if rc == 0 {
                break;
            }
            if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
                return Err(CageError::Io(std::io::Error::last_os_error()));
            }
        }
        Ok(PinStoreLockGuard { _file: lf })
    }
    #[cfg(not(unix))]
    {
        Ok(PinStoreLockGuard {})
    }
}

pub fn try_load_pin_store_at(store_path: &Path) -> Result<McpPinStore> {
    let meta = match fs::symlink_metadata(store_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(McpPinStore {
                version: 1,
                pins: BTreeMap::new(),
            });
        }
        Err(e) => {
            return Err(CageError::Command(format!(
                "MCP pin store unreadable at {}: {e}",
                store_path.display()
            )));
        }
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(CageError::Command(format!(
            "MCP pin store at {} is a symlink or non-regular file (possible tampering)",
            store_path.display()
        )));
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(store_path).map_err(|e| {
        CageError::Command(format!(
            "MCP pin store unreadable at {}: {e}",
            store_path.display()
        ))
    })?;
    if !file.metadata()?.is_file() {
        return Err(CageError::Command(format!(
            "MCP pin store at {} is not a regular file",
            store_path.display()
        )));
    }
    let mut raw = Vec::new();
    file.take((MAX_PIN_STORE_BYTES as u64).saturating_add(1))
        .read_to_end(&mut raw)?;
    if raw.len() > MAX_PIN_STORE_BYTES {
        return Err(CageError::Command(format!(
            "MCP pin store at {} exceeds 4 MiB safety limit",
            store_path.display()
        )));
    }
    let text = String::from_utf8(raw).map_err(|e| {
        CageError::Command(format!(
            "MCP pin store corrupted (invalid UTF-8) at {}: {e}",
            store_path.display()
        ))
    })?;
    if text.trim().is_empty() {
        return Err(CageError::Command(format!(
            "MCP pin store at {} is empty or corrupted",
            store_path.display()
        )));
    }
    let mut store: McpPinStore = serde_json::from_str(&text).map_err(|e| {
        CageError::Command(format!(
            "MCP pin store corrupted at {}: {e}",
            store_path.display()
        ))
    })?;
    if store.version == 0 {
        store.version = 1;
    }
    Ok(store)
}

pub fn load_pin_store_at(store_path: &Path) -> Result<McpPinStore> {
    try_load_pin_store_at(store_path)
}

fn save_pin_store_at(store_path: &Path, store: &McpPinStore) -> Result<()> {
    let body = format!("{}\n", serde_json::to_string_pretty(store)?);
    crate::config::write_private_atomic_file(store_path, body.as_bytes())
}

pub fn pin_probe_result_at(store_path: &Path, probe: &McpProbeResult) -> Result<McpPinRecord> {
    if !probe.reachable {
        let detail = probe.error.as_deref().unwrap_or("unreachable");
        return Err(CageError::Command(format!(
            "Cannot pin unreachable MCP server '{}': {detail}",
            probe.server_name
        )));
    }
    let source_id = if probe.source_id.is_empty() {
        probe.source.clone()
    } else {
        probe.source_id.clone()
    };
    let scope_path = if is_project_scoped_source(&source_id) {
        canonical_scope_opt(probe.scope_path.as_deref())
    } else {
        None
    };
    let mut tool_hashes = BTreeMap::new();
    let mut tool_snapshots = BTreeMap::new();
    for t in &probe.tools {
        tool_hashes.insert(t.name.clone(), t.schema_sha256.clone());
        tool_snapshots.insert(
            t.name.clone(),
            PinnedToolSnapshot {
                description: t.description.clone(),
                input_schema_json: t.input_schema_json.clone(),
                schema_sha256: t.schema_sha256.clone(),
            },
        );
    }
    let record = McpPinRecord {
        source_id: source_id.clone(),
        scope_path: scope_path.clone(),
        server_name: probe.server_name.clone(),
        schema_bundle_sha256: probe.schema_bundle_sha256.clone(),
        instructions: probe.instructions.clone(),
        tool_hashes,
        tool_snapshots,
        pinned_at: Utc::now(),
    };

    let _lock = acquire_pin_store_lock(store_path)?;
    let mut store = try_load_pin_store_at(store_path)?;
    store.version = 1;
    let key = scoped_pin_key(&source_id, scope_path.as_deref(), &probe.server_name);
    store.pins.insert(key, record.clone());
    save_pin_store_at(store_path, &store)?;
    Ok(record)
}

pub fn diff_mcp_pin(
    server_name: &str,
    source_id: Option<&str>,
) -> Result<McpPinDiffReport> {
    diff_mcp_pin_with_options(server_name, source_id, None, Duration::from_secs(6))
}

pub fn diff_mcp_pin_with_options(
    server_name: &str,
    source_id: Option<&str>,
    cwd: Option<&Path>,
    timeout: Duration,
) -> Result<McpPinDiffReport> {
    let home = dirs::home_dir();
    let cur = std::env::current_dir().ok();
    diff_mcp_pin_in(
        home.as_deref(),
        cwd.or(cur.as_deref()),
        server_name,
        source_id,
        timeout,
        default_pin_store_path().as_deref(),
    )
}

pub fn diff_mcp_pin_in(
    home: Option<&Path>,
    cwd: Option<&Path>,
    server_name: &str,
    source_id: Option<&str>,
    timeout: Duration,
    pin_store_path: Option<&Path>,
) -> Result<McpPinDiffReport> {
    let store_path = pin_store_path
        .map(Path::to_path_buf)
        .or_else(default_pin_store_path)
        .ok_or_else(|| CageError::NotFound("Home directory unavailable for pin store".into()))?;
    let store = try_load_pin_store_at(&store_path)?;

    // Gather specs from both client configs AND Gateway Vault so migrated servers can also be diffed
    let mut specs = list_mcp_server_specs_in(home, cwd);
    let vault_path = home
        .map(|h| h.join(".config/cage/gateway-upstreams.json"))
        .or_else(crate::mcp_gateway::default_gateway_vault_path);
    if let Some(vp) = vault_path {
        let vault = crate::mcp_gateway::load_gateway_vault_at(&vp);
        for vspec in vault.upstreams.into_values() {
            if !specs.iter().any(|s| {
                s.name.eq_ignore_ascii_case(&vspec.name)
                    && s.source_id.eq_ignore_ascii_case(&vspec.source_id)
            }) {
                specs.push(vspec);
            }
        }
    }

    let want_src = source_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(normalize_mcp_source_id);

    let spec = specs
        .into_iter()
        .find(|s| {
            s.name.eq_ignore_ascii_case(server_name)
                && want_src.as_deref().is_none_or(|ws| {
                    normalize_mcp_source_id(&s.source_id) == ws
                        || normalize_mcp_source_id(&s.source) == ws
                })
        })
        .ok_or_else(|| {
            CageError::NotFound(format!("未找到 MCP 服务 `{server_name}`"))
        })?;

    let probe = probe_mcp_server_with_timeout(&spec, timeout, Some(&store_path));
    let pinned = lookup_pin_for_probe(&store, &probe).cloned();

    let Some(rec) = pinned else {
        return Ok(McpPinDiffReport {
            server_name: probe.server_name,
            source_id: probe.source_id,
            pin_status: probe.pin_status,
            pinned_at: None,
            pinned_sha256: None,
            current_sha256: probe.schema_bundle_sha256,
            reachable: probe.reachable,
            error: probe.error,
            instructions_changed: false,
            pinned_instructions: None,
            current_instructions: probe.instructions,
            new_instructions_risk_findings: probe.instructions_risk_findings,
            added_tools: probe.tools.into_iter().map(|t| t.name).collect(),
            removed_tools: Vec::new(),
            changed_tools: Vec::new(),
        });
    };

    let current_map: HashMap<&str, &McpToolInfo> = probe
        .tools
        .iter()
        .map(|t| (t.name.as_str(), t))
        .collect();

    let mut added_tools: Vec<String> = Vec::new();
    let mut changed_tools: Vec<McpPinToolDiff> = Vec::new();
    for t in &probe.tools {
        match rec.tool_hashes.get(&t.name) {
            None => added_tools.push(t.name.clone()),
            Some(old_sha) if old_sha != &t.schema_sha256 => {
                let snap = rec.tool_snapshots.get(&t.name);
                let schema_changed = snap
                    .map(|s| s.input_schema_json != t.input_schema_json)
                    .unwrap_or(true);
                changed_tools.push(McpPinToolDiff {
                    tool_name: t.name.clone(),
                    pinned_sha256: old_sha.clone(),
                    current_sha256: t.schema_sha256.clone(),
                    pinned_description: snap.map(|s| s.description.clone()),
                    current_description: t.description.clone(),
                    schema_changed,
                    new_risk_findings: t.risk_findings.clone(),
                });
            }
            Some(_) => {}
        }
    }
    let mut removed_tools: Vec<String> = rec
        .tool_hashes
        .keys()
        .filter(|name| !current_map.contains_key(name.as_str()))
        .cloned()
        .collect();
    added_tools.sort();
    removed_tools.sort();
    changed_tools.sort_by(|a, b| a.tool_name.cmp(&b.tool_name));

    let instructions_changed = rec.instructions != probe.instructions
        && (rec.instructions.is_some() || probe.instructions.is_some());

    Ok(McpPinDiffReport {
        server_name: probe.server_name,
        source_id: probe.source_id,
        pin_status: probe.pin_status,
        pinned_at: Some(rec.pinned_at),
        pinned_sha256: Some(rec.schema_bundle_sha256),
        current_sha256: probe.schema_bundle_sha256,
        reachable: probe.reachable,
        error: probe.error,
        instructions_changed,
        pinned_instructions: rec.instructions,
        current_instructions: probe.instructions,
        new_instructions_risk_findings: probe.instructions_risk_findings,
        added_tools,
        removed_tools,
        changed_tools,
    })
}

pub fn pin_mcp_server(source_id: &str, server_name: &str) -> Result<McpPinRecord> {
    pin_mcp_server_with_options(
        source_id,
        server_name,
        None,
        Duration::from_secs(5),
        default_pin_store_path().as_deref(),
    )
}

fn normalize_mcp_source_id(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    match lower.as_str() {
        "claude" | "claude code" => "claude".to_string(),
        "claude-desktop" | "claude desktop" => "claude-desktop".to_string(),
        "claude-settings" | "claude settings" => "claude-settings".to_string(),
        "codex" | "codex cli" => "codex".to_string(),
        "antigravity" => "antigravity".to_string(),
        "opencode" => "opencode".to_string(),
        "zcode" => "zcode".to_string(),
        "pi" | "pi / oh-my-pi" => "pi".to_string(),
        "copilot" | "github copilot" => "copilot".to_string(),
        "cursor" => "cursor".to_string(),
        "gemini" | "gemini cli" => "gemini".to_string(),
        "windsurf" => "windsurf".to_string(),
        "trae" => "trae".to_string(),
        "project-mcp" | "project .mcp.json" | "project (.mcp.json)" => "project-mcp".to_string(),
        _ => {
            if lower.starts_with("claude code · ") || lower == "claude-project" {
                "claude-project".to_string()
            } else {
                lower
            }
        }
    }
}

pub fn pin_mcp_server_with_options(
    source_id: &str,
    server_name: &str,
    cwd: Option<&Path>,
    timeout: Duration,
    pin_store_path: Option<&Path>,
) -> Result<McpPinRecord> {
    let home = dirs::home_dir();
    pin_mcp_server_in(
        home.as_deref(),
        source_id,
        server_name,
        cwd,
        timeout,
        pin_store_path,
    )
}

pub fn pin_mcp_server_in(
    home: Option<&Path>,
    source_id: &str,
    server_name: &str,
    cwd: Option<&Path>,
    timeout: Duration,
    pin_store_path: Option<&Path>,
) -> Result<McpPinRecord> {
    let store_path = pin_store_path
        .map(Path::to_path_buf)
        .or_else(default_pin_store_path)
        .ok_or_else(|| CageError::NotFound("Home directory unavailable for pin store".into()))?;

    let specs = list_mcp_server_specs_in(home, cwd);
    let trimmed_src = source_id.trim();
    let lower_src = trimmed_src.to_ascii_lowercase();
    let norm_src = normalize_mcp_source_id(trimmed_src);
    let canon_cwd = cwd.and_then(|c| canonical_scope_opt(Some(&c.display().to_string())));

    let candidates: Vec<McpServerSpec> = specs
        .into_iter()
        .filter(|s| {
            s.name == server_name
                && (s.source_id.to_ascii_lowercase() == lower_src
                    || s.source.to_ascii_lowercase() == lower_src
                    || s.source_id.to_ascii_lowercase() == norm_src)
        })
        .collect();

    let pick_unique = |mut list: Vec<McpServerSpec>| -> Result<Option<McpServerSpec>> {
        match list.len() {
            0 => Ok(None),
            1 => Ok(Some(list.remove(0))),
            _ => {
                if list.iter().any(|s| is_project_scoped_source(&s.source_id)) {
                    Err(CageError::Command(format!(
                        "Multiple project-scoped MCP servers match '{server_name}'; pass --cwd to select the project"
                    )))
                } else {
                    Ok(Some(list.remove(0)))
                }
            }
        }
    };

    let spec = if let Some(ref want_cwd) = canon_cwd {
        let tier1: Vec<McpServerSpec> = candidates
            .iter()
            .filter(|s| {
                s.source.eq_ignore_ascii_case(trimmed_src)
                    && canonical_scope_opt(s.project_path.as_deref()).as_deref()
                        == Some(want_cwd.as_str())
            })
            .cloned()
            .collect();
        if let Some(chosen) = pick_unique(tier1)? {
            chosen
        } else {
            let tier2: Vec<McpServerSpec> = candidates
                .iter()
                .filter(|s| s.source.eq_ignore_ascii_case(trimmed_src))
                .cloned()
                .collect();
            if let Some(chosen) = pick_unique(tier2)? {
                chosen
            } else {
                let tier3: Vec<McpServerSpec> = candidates
                    .iter()
                    .filter(|s| {
                        (s.source_id.eq_ignore_ascii_case(&norm_src)
                            || s.source_id.eq_ignore_ascii_case(&lower_src))
                            && canonical_scope_opt(s.project_path.as_deref()).as_deref()
                                == Some(want_cwd.as_str())
                    })
                    .cloned()
                    .collect();
                if let Some(chosen) = pick_unique(tier3)? {
                    chosen
                } else {
                    let tier4: Vec<McpServerSpec> = candidates
                        .into_iter()
                        .filter(|s| {
                            s.source_id.eq_ignore_ascii_case(&norm_src)
                                || s.source_id.eq_ignore_ascii_case(&lower_src)
                        })
                        .collect();
                    pick_unique(tier4)?.ok_or_else(|| {
                        CageError::NotFound(format!(
                            "MCP server '{server_name}' not found under source '{source_id}'"
                        ))
                    })?
                }
            }
        }
    } else {
        let tier2: Vec<McpServerSpec> = candidates
            .iter()
            .filter(|s| s.source.eq_ignore_ascii_case(trimmed_src))
            .cloned()
            .collect();
        if let Some(chosen) = pick_unique(tier2)? {
            chosen
        } else {
            let tier4: Vec<McpServerSpec> = candidates
                .into_iter()
                .filter(|s| {
                    s.source_id.eq_ignore_ascii_case(&norm_src)
                        || s.source_id.eq_ignore_ascii_case(&lower_src)
                })
                .collect();
            pick_unique(tier4)?.ok_or_else(|| {
                CageError::NotFound(format!(
                    "MCP server '{server_name}' not found under source '{source_id}'"
                ))
            })?
        }
    };

    let probe = probe_mcp_server_with_timeout(&spec, timeout, None);
    pin_probe_result_at(&store_path, &probe)
}

pub fn unpin_mcp_server(source_id: &str, server_name: &str) -> Result<bool> {
    unpin_mcp_server_with_options(source_id, server_name, None, default_pin_store_path().as_deref())
}

pub fn unpin_mcp_server_with_options(
    source_id: &str,
    server_name: &str,
    cwd: Option<&Path>,
    pin_store_path: Option<&Path>,
) -> Result<bool> {
    let store_path = pin_store_path
        .map(Path::to_path_buf)
        .or_else(default_pin_store_path)
        .ok_or_else(|| CageError::NotFound("Home directory unavailable for pin store".into()))?;
    unpin_mcp_server_in(&store_path, source_id, server_name, cwd)
}

pub fn unpin_mcp_server_at(
    store_path: &Path,
    source_id: &str,
    server_name: &str,
) -> Result<bool> {
    unpin_mcp_server_in(store_path, source_id, server_name, None)
}

pub fn unpin_mcp_server_in(
    store_path: &Path,
    source_id: &str,
    server_name: &str,
    cwd: Option<&Path>,
) -> Result<bool> {
    if matches!(
        fs::symlink_metadata(store_path),
        Err(ref e) if e.kind() == std::io::ErrorKind::NotFound
    ) {
        return Ok(false);
    }
    let _lock = acquire_pin_store_lock(store_path)?;
    let mut store = try_load_pin_store_at(store_path)?;
    let trimmed_src = source_id.trim();
    let norm_src = normalize_mcp_source_id(trimmed_src);
    let scoped = is_project_scoped_source(&norm_src);

    let matched_key = if scoped {
        let explicit_scope = cwd.and_then(|c| canonical_scope_opt(Some(&c.display().to_string())));
        if let Some(ref sc) = explicit_scope {
            let scoped_k = scoped_pin_key(&norm_src, Some(sc), server_name);
            let legacy_k = legacy_scoped_pin_key(&norm_src, Some(sc), server_name);
            if store.pins.contains_key(&scoped_k) {
                Some(scoped_k)
            } else if store.pins.contains_key(&legacy_k) {
                Some(legacy_k)
            } else {
                store
                    .pins
                    .iter()
                    .find(|(_k, rec)| {
                        rec.server_name == server_name
                            && normalize_mcp_source_id(&rec.source_id) == norm_src
                            && canonical_scope_opt(rec.scope_path.as_deref()).as_deref()
                                == Some(sc.as_str())
                    })
                    .map(|(k, _)| k.clone())
            }
        } else {
            let cur_dir_scope = std::env::current_dir()
                .ok()
                .and_then(|c| canonical_scope_opt(Some(&c.display().to_string())));
            let matching_keys: Vec<String> = store
                .pins
                .iter()
                .filter(|(_k, rec)| {
                    rec.server_name == server_name
                        && (rec.source_id.eq_ignore_ascii_case(trimmed_src)
                            || rec.source_id.eq_ignore_ascii_case(&norm_src)
                            || normalize_mcp_source_id(&rec.source_id) == norm_src)
                })
                .map(|(k, _)| k.clone())
                .collect();

            if let Some(ref cur_sc) = cur_dir_scope {
                if let Some(cur_match) = matching_keys.iter().find(|k| {
                    store
                        .pins
                        .get(*k)
                        .and_then(|rec| canonical_scope_opt(rec.scope_path.as_deref()))
                        .as_deref()
                        == Some(cur_sc.as_str())
                }) {
                    Some(cur_match.clone())
                } else if matching_keys.len() == 1 {
                    Some(matching_keys[0].clone())
                } else if matching_keys.len() > 1 {
                    return Err(CageError::Command(format!(
                        "Multiple project-scoped pins match '{server_name}'; pass --cwd to select the project"
                    )));
                } else {
                    None
                }
            } else if matching_keys.len() == 1 {
                Some(matching_keys[0].clone())
            } else if matching_keys.len() > 1 {
                return Err(CageError::Command(format!(
                    "Multiple project-scoped pins match '{server_name}'; pass --cwd to select the project"
                )));
            } else {
                None
            }
        }
    } else {
        let key_exact = pin_key(trimmed_src, server_name);
        let key_norm = pin_key(&norm_src, server_name);
        let legacy_exact = legacy_pin_key(trimmed_src, server_name);
        let legacy_norm = legacy_pin_key(&norm_src, server_name);
        if store.pins.contains_key(&key_exact) {
            Some(key_exact)
        } else if store.pins.contains_key(&key_norm) {
            Some(key_norm)
        } else if store.pins.contains_key(&legacy_exact) {
            Some(legacy_exact)
        } else if store.pins.contains_key(&legacy_norm) {
            Some(legacy_norm)
        } else {
            store
                .pins
                .iter()
                .find(|(_k, rec)| {
                    rec.server_name == server_name
                        && (rec.source_id.eq_ignore_ascii_case(trimmed_src)
                            || rec.source_id.eq_ignore_ascii_case(&norm_src)
                            || normalize_mcp_source_id(&rec.source_id) == norm_src)
                })
                .map(|(k, _)| k.clone())
        }
    };

    let removed = matched_key
        .and_then(|k| store.pins.remove(&k))
        .is_some();
    if removed {
        save_pin_store_at(store_path, &store)?;
    }
    Ok(removed)
}

pub fn verify_mcp_pins(probes: &mut [McpProbeResult]) -> Vec<(String, String, McpPinStatus)> {
    let Some(path) = default_pin_store_path() else {
        return probes
            .iter()
            .map(|p| (p.source_id.clone(), p.server_name.clone(), p.pin_status.clone()))
            .collect();
    };
    verify_mcp_pins_at(&path, probes)
}

pub fn verify_mcp_pins_at(
    store_path: &Path,
    probes: &mut [McpProbeResult],
) -> Vec<(String, String, McpPinStatus)> {
    verify_mcp_pins_at_inner(store_path, probes).0
}

fn lookup_pin_for_probe<'a>(
    store: &'a McpPinStore,
    probe: &McpProbeResult,
) -> Option<&'a McpPinRecord> {
    let norm_id = normalize_mcp_source_id(&probe.source);
    let norm_src_id = normalize_mcp_source_id(&probe.source_id);
    if is_project_scoped_source(&probe.source_id) && probe.scope_path.is_some() {
        let key_scoped = scoped_pin_key(
            &probe.source_id,
            probe.scope_path.as_deref(),
            &probe.server_name,
        );
        let key_scoped_norm =
            scoped_pin_key(&norm_id, probe.scope_path.as_deref(), &probe.server_name);
        let key_scoped_src_norm =
            scoped_pin_key(&norm_src_id, probe.scope_path.as_deref(), &probe.server_name);
        let legacy_scoped = legacy_scoped_pin_key(
            &probe.source_id,
            probe.scope_path.as_deref(),
            &probe.server_name,
        );
        let legacy_scoped_norm =
            legacy_scoped_pin_key(&norm_id, probe.scope_path.as_deref(), &probe.server_name);
        let legacy_scoped_src_norm =
            legacy_scoped_pin_key(&norm_src_id, probe.scope_path.as_deref(), &probe.server_name);
        store
            .pins
            .get(&key_scoped)
            .or_else(|| store.pins.get(&key_scoped_norm))
            .or_else(|| store.pins.get(&key_scoped_src_norm))
            .or_else(|| store.pins.get(&legacy_scoped))
            .or_else(|| store.pins.get(&legacy_scoped_norm))
            .or_else(|| store.pins.get(&legacy_scoped_src_norm))
    } else {
        let key_primary = pin_key(&probe.source_id, &probe.server_name);
        let key_fallback = pin_key(&probe.source, &probe.server_name);
        let key_norm = pin_key(&norm_id, &probe.server_name);
        let key_src_norm = pin_key(&norm_src_id, &probe.server_name);
        let legacy_primary = legacy_pin_key(&probe.source_id, &probe.server_name);
        let legacy_fallback = legacy_pin_key(&probe.source, &probe.server_name);
        let legacy_norm = legacy_pin_key(&norm_id, &probe.server_name);
        let legacy_src_norm = legacy_pin_key(&norm_src_id, &probe.server_name);
        store
            .pins
            .get(&key_primary)
            .or_else(|| store.pins.get(&key_fallback))
            .or_else(|| store.pins.get(&key_norm))
            .or_else(|| store.pins.get(&key_src_norm))
            .or_else(|| store.pins.get(&legacy_primary))
            .or_else(|| store.pins.get(&legacy_fallback))
            .or_else(|| store.pins.get(&legacy_norm))
            .or_else(|| store.pins.get(&legacy_src_norm))
    }
}

pub(super) fn verify_mcp_pins_at_inner(
    store_path: &Path,
    probes: &mut [McpProbeResult],
) -> (Vec<(String, String, McpPinStatus)>, Option<String>) {
    let store = match try_load_pin_store_at(store_path) {
        Ok(s) => s,
        Err(err) => {
            let msg = err.to_string();
            let mut results = Vec::with_capacity(probes.len());
            for probe in probes.iter_mut() {
                let status = McpPinStatus::PinStoreCorrupted { error: msg.clone() };
                probe.pin_status = status.clone();
                results.push((probe.source_id.clone(), probe.server_name.clone(), status));
            }
            return (results, Some(msg));
        }
    };
    let mut results = Vec::with_capacity(probes.len());
    for probe in probes.iter_mut() {
        let pin = lookup_pin_for_probe(&store, probe);
        let status = match pin {
            None => McpPinStatus::Unpinned,
            Some(_rec) if !probe.reachable => McpPinStatus::Pinned,
            Some(rec) => {
                if probe.schema_bundle_sha256 == rec.schema_bundle_sha256 {
                    McpPinStatus::Pinned
                } else {
                    McpPinStatus::Tampered {
                        pinned_sha256: rec.schema_bundle_sha256.clone(),
                        current_sha256: probe.schema_bundle_sha256.clone(),
                    }
                }
            }
        };
        probe.pin_status = status.clone();
        results.push((probe.source_id.clone(), probe.server_name.clone(), status));
    }
    (results, None)
}

