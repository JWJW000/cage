use super::*;
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

pub fn config_path() -> Option<PathBuf> {
    dirs::home_dir().map(|h| h.join(".config").join("cage").join("config.json"))
}

pub fn runtime_policy_snapshot_path() -> Option<PathBuf> {
    dirs::home_dir().map(|h| {
        h.join(".config")
            .join("cage")
            .join("runtime-policy-snapshot.json")
    })
}

/// Sanitized subset of `CageConfig` safe for read-only exposure inside Seatbelt sandboxes
/// (strictly excludes LLM API keys and credentials).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub(super) struct RuntimePolicySnapshot {
    pub currency: String,
    pub fx_rate: f64,
    pub group_multiplier: f64,
    pub disable_cache_discount: bool,
    pub monthly_budget_usd: Option<f64>,
    pub block_limit_usd: Option<f64>,
    pub budget_guard_mode: String,
    pub session_cost_warn_usd: Option<f64>,
    pub rule_overrides: HashMap<String, String>,
    pub custom_rules: Vec<CustomGuardRule>,
    pub trusted_dirs: Vec<String>,
    pub custom_model_pricing: Vec<ModelPricingOverride>,
    pub interactive_approval: bool,
    pub approval_timeout_secs: u64,
    pub loop_guard_mode: String,
    pub auto_checkpoint_mode: String,
    pub auto_checkpoint_keep: usize,
    pub mcp_tool_rules: Vec<String>,
}

pub(super) static ATOMIC_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn is_cage_owned_config_dir(dir: &Path) -> bool {
    let Some(home) = dirs::home_dir() else {
        return false;
    };
    let cage_root = home.join(".config").join("cage");
    if dir == cage_root || dir.starts_with(&cage_root) {
        return true;
    }
    if let (Ok(cd), Ok(cr)) = (fs::canonicalize(dir), fs::canonicalize(&cage_root)) {
        return cd == cr || cd.starts_with(&cr);
    }
    false
}

fn is_shared_config_root(dir: &Path) -> bool {
    let Some(home) = dirs::home_dir() else {
        return false;
    };
    let cfg_root = home.join(".config");
    if dir == cfg_root {
        return true;
    }
    if let (Ok(cd), Ok(cr)) = (fs::canonicalize(dir), fs::canonicalize(&cfg_root)) {
        return cd == cr;
    }
    false
}

pub(super) fn ensure_private_parent_dir(parent: &Path) -> Result<()> {
    use std::path::Component;
    let mut cur = PathBuf::new();
    for comp in parent.components() {
        cur.push(comp);
        if matches!(
            comp,
            Component::RootDir | Component::Prefix(_) | Component::CurDir
        ) {
            continue;
        }
        let is_os_root_symlink =
            cur == Path::new("/tmp") || cur == Path::new("/var") || cur == Path::new("/etc");
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() && !is_os_root_symlink {
                    return Err(CageError::SafetyBlocked(format!(
                        "拒绝写入符号链接父目录：{}",
                        cur.display()
                    )));
                }
                if !meta.is_dir() && !is_os_root_symlink {
                    return Err(CageError::Io(std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        format!("父路径不是目录：{}", cur.display()),
                    )));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut builder = fs::DirBuilder::new();
                #[cfg(unix)]
                if !is_shared_config_root(&cur) {
                    use std::os::unix::fs::DirBuilderExt;
                    builder.mode(0o700);
                }
                match builder.create(&cur) {
                    Ok(()) => {}
                    Err(ce) if ce.kind() == std::io::ErrorKind::AlreadyExists => {
                        let meta = fs::symlink_metadata(&cur)?;
                        if meta.file_type().is_symlink() || !meta.is_dir() {
                            return Err(CageError::SafetyBlocked(format!(
                                "拒绝写入符号链接父目录：{}",
                                cur.display()
                            )));
                        }
                    }
                    Err(ce) => return Err(CageError::Io(ce)),
                }
            }
            Err(e) => return Err(CageError::Io(e)),
        }
    }

    #[cfg(unix)]
    if is_cage_owned_config_dir(parent) {
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

/// Atomically write a private `0o600` file via unique `create_new` tempfile, refusing symlink targets.
pub fn write_private_atomic_file(path: &Path, content: &[u8]) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(CageError::SafetyBlocked(format!(
                "拒绝写入符号链接目标：{}",
                path.display()
            )));
        }
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            ensure_private_parent_dir(parent)?;
        }
    }

    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("cage.tmp");
    let pid = std::process::id();
    let mut tmp = PathBuf::new();
    let mut f = None;
    for _ in 0..16 {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = ATOMIC_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let candidate = path.with_file_name(format!(".{file_name}.{pid}.{nanos}.{seq}.tmp"));
        let mut opts = fs::OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(file) => {
                tmp = candidate;
                f = Some(file);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(CageError::Io(e)),
        }
    }
    let mut f = f.ok_or_else(|| {
        CageError::Io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "无法创建唯一临时文件",
        ))
    })?;
    use std::io::Write;
    if let Err(e) = f.write_all(content).and_then(|_| f.sync_all()) {
        let _ = fs::remove_file(&tmp);
        return Err(CageError::Io(e));
    }
    drop(f);
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(CageError::Io(e));
    }
    Ok(())
}

pub(super) fn read_config_file_bounded_nofollow(path: &Path, max_bytes: usize) -> std::io::Result<String> {
    use std::io::Read;
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "config path must be a regular non-symlink file",
        ));
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "config path is not a regular file",
        ));
    }
    let mut buf = Vec::new();
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "config file exceeds size limit",
        ));
    }
    String::from_utf8(buf).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

const MAX_CONFIG_FILE_BYTES: usize = 2 * 1024 * 1024;

pub fn write_runtime_policy_snapshot(cfg: &CageConfig) -> Result<()> {
    let Some(path) = runtime_policy_snapshot_path() else {
        return Ok(());
    };
    let snap = RuntimePolicySnapshot {
        currency: cfg.currency.clone(),
        fx_rate: cfg.fx_rate,
        group_multiplier: cfg.group_multiplier,
        disable_cache_discount: cfg.disable_cache_discount,
        monthly_budget_usd: Some(cfg.monthly_budget_usd),
        block_limit_usd: Some(cfg.block_limit_usd),
        budget_guard_mode: cfg.budget_guard_mode.clone(),
        session_cost_warn_usd: Some(cfg.session_cost_warn_usd),
        rule_overrides: cfg.rule_overrides.clone(),
        custom_rules: cfg.custom_rules.clone(),
        trusted_dirs: cfg.trusted_dirs.clone(),
        custom_model_pricing: cfg.custom_model_pricing.clone(),
        interactive_approval: cfg.interactive_approval,
        approval_timeout_secs: cfg.approval_timeout_secs,
        loop_guard_mode: cfg.loop_guard_mode.clone(),
        auto_checkpoint_mode: cfg.auto_checkpoint_mode.clone(),
        auto_checkpoint_keep: cfg.auto_checkpoint_keep,
        mcp_tool_rules: cfg.mcp_tool_rules.clone(),
    };
    let body = serde_json::to_string_pretty(&snap)?;
    write_private_atomic_file(&path, format!("{body}\n").as_bytes())
}

pub(super) fn parse_config_json(text: &str) -> std::result::Result<CageConfig, String> {
    let raw_val = serde_json::from_str::<serde_json::Value>(text)
        .map_err(|e| format!("JSON 解析失败：{e}"))?;
    let Some(obj) = raw_val.as_object() else {
        return Err("根节点必须为 JSON 对象".into());
    };
    let has_llm_hub = obj.contains_key("llm_hub");
    let mut cfg: CageConfig =
        serde_json::from_value(raw_val).map_err(|e| format!("字段反序列化失败：{e}"))?;
    if has_llm_hub {
        cfg.normalize_llm_hub_fields();
    } else {
        cfg.normalize_llm_hub();
    }
    for preset in &mut cfg.launch_presets {
        let prof_raw = preset.sandbox_profile.trim();
        if prof_raw.is_empty() {
            preset.sandbox_profile = crate::sandbox::SandboxProfileKind::Strict.as_str().to_string();
        } else if let Ok(prof) = crate::sandbox::SandboxProfileKind::parse(prof_raw) {
            preset.sandbox_profile = prof.as_str().to_string();
        }
        let env_raw = preset.env_policy.trim();
        if env_raw.is_empty() {
            preset.env_policy = crate::sandbox::SandboxEnvPolicy::Scrub.as_str().to_string();
        } else if let Ok(env_p) = crate::sandbox::SandboxEnvPolicy::parse(env_raw) {
            preset.env_policy = env_p.as_str().to_string();
        }
    }
    Ok(cfg)
}

pub fn load_config_strict() -> Result<CageConfig> {
    let Some(path) = config_path() else {
        return Ok(CageConfig::default());
    };
    match read_config_file_bounded_nofollow(&path, MAX_CONFIG_FILE_BYTES) {
        Ok(text) => parse_config_json(&text).map_err(|reason| {
            CageError::SafetyBlocked(format!(
                "配置文件 {} 格式损坏（{reason}），已拒绝覆盖以防止配置丢失",
                path.display()
            ))
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(CageConfig::default()),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::InvalidInput
                    | std::io::ErrorKind::InvalidData
                    | std::io::ErrorKind::PermissionDenied
            ) =>
        {
            Err(CageError::SafetyBlocked(format!(
                "拒绝读写异常配置文件 {}：{e}",
                path.display()
            )))
        }
        Err(e) => Err(CageError::Io(e)),
    }
}

pub fn load_config() -> CageConfig {
    let path = match config_path() {
        Some(p) => p,
        None => return CageConfig::default(),
    };
    match read_config_file_bounded_nofollow(&path, MAX_CONFIG_FILE_BYTES) {
        Ok(text) => parse_config_json(&text).unwrap_or_default(),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            // Inside Seatbelt sandbox, `config.json` is intentionally unreadable (protects LLM API keys).
            // Fall back to sanitized read-only `runtime-policy-snapshot.json` so guard rules remain enforced!
            if let Some(snap_path) = runtime_policy_snapshot_path() {
                if let Ok(snap_text) =
                    read_config_file_bounded_nofollow(&snap_path, MAX_CONFIG_FILE_BYTES)
                {
                    if let Ok(snap) = serde_json::from_str::<RuntimePolicySnapshot>(&snap_text) {
                        let mut cfg = CageConfig::default();
                        if !snap.currency.is_empty() {
                            cfg.currency = snap.currency;
                        }
                        if snap.fx_rate.is_finite() && snap.fx_rate > 0.0 {
                            cfg.fx_rate = snap.fx_rate;
                        }
                        if snap.group_multiplier.is_finite() && snap.group_multiplier > 0.0 {
                            cfg.group_multiplier = snap.group_multiplier;
                        }
                        cfg.disable_cache_discount = snap.disable_cache_discount;
                        if let Some(v) = snap.monthly_budget_usd {
                            if v.is_finite() && v >= 0.0 {
                                cfg.monthly_budget_usd = v;
                            }
                        }
                        if let Some(v) = snap.block_limit_usd {
                            if v.is_finite() && v >= 0.0 {
                                cfg.block_limit_usd = v;
                            }
                        }
                        if !snap.budget_guard_mode.is_empty() {
                            cfg.budget_guard_mode = snap.budget_guard_mode;
                        }
                        if let Some(v) = snap.session_cost_warn_usd {
                            if v.is_finite() && v >= 0.0 {
                                cfg.session_cost_warn_usd = v;
                            }
                        }
                        cfg.rule_overrides = snap.rule_overrides;
                        cfg.custom_rules = snap.custom_rules;
                        cfg.trusted_dirs = snap.trusted_dirs;
                        cfg.custom_model_pricing = snap.custom_model_pricing;
                        cfg.interactive_approval = snap.interactive_approval;
                        if snap.approval_timeout_secs > 0 {
                            cfg.approval_timeout_secs = snap.approval_timeout_secs;
                        }
                        if !snap.loop_guard_mode.is_empty() {
                            cfg.loop_guard_mode = snap.loop_guard_mode;
                        }
                        if !snap.auto_checkpoint_mode.is_empty() {
                            cfg.auto_checkpoint_mode = snap.auto_checkpoint_mode;
                        }
                        if snap.auto_checkpoint_keep > 0 {
                            cfg.auto_checkpoint_keep = snap.auto_checkpoint_keep;
                        }
                        cfg.mcp_tool_rules = snap.mcp_tool_rules;
                        return cfg;
                    }
                }
            }
            CageConfig::default()
        }
        Err(_) => CageConfig::default(),
    }
}

fn acquire_config_lock(path: &Path) -> Result<crate::system::AdvisoryFileLock> {
    if let Some(parent) = path.parent() {
        ensure_private_parent_dir(parent)?;
    }
    let lock_path = path.with_file_name("config.lock");
    crate::system::AdvisoryFileLock::acquire_exclusive(&lock_path)
}

fn save_config_unlocked(path: &Path, cfg: &CageConfig) -> Result<()> {
    let mut out = cfg.clone();
    out.normalize_llm_hub_fields();
    out.sync_legacy_llm_from_hub();
    let body = serde_json::to_string_pretty(&out)?;
    write_private_atomic_file(path, format!("{body}\n").as_bytes())?;
    let _ = write_runtime_policy_snapshot(&out);
    Ok(())
}

pub fn save_config(cfg: &CageConfig) -> Result<()> {
    let Some(path) = config_path() else {
        return Ok(());
    };
    let _lock = acquire_config_lock(&path)?;
    save_config_unlocked(&path, cfg)
}

pub fn update_config_atomic_with<F, R>(f: F) -> Result<R>
where
    F: FnOnce(&mut CageConfig) -> Result<(bool, R)>,
{
    let Some(path) = config_path() else {
        let mut cfg = CageConfig::default();
        let (_, res) = f(&mut cfg)?;
        return Ok(res);
    };
    let _lock = acquire_config_lock(&path)?;
    let mut cfg = load_config_strict()?;
    let (should_save, res) = f(&mut cfg)?;
    if should_save {
        save_config_unlocked(&path, &cfg)?;
    }
    Ok(res)
}

pub fn update_config_atomic<F>(f: F) -> Result<CageConfig>
where
    F: FnOnce(&mut CageConfig) -> Result<()>,
{
    update_config_atomic_with(|cfg| {
        f(cfg)?;
        Ok((true, cfg.clone()))
    })
}

