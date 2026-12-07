use super::*;

pub(super) struct ChildGuard {
    child: Child,
}

impl ChildGuard {
    pub(super) fn new(child: Child) -> Self {
        Self { child }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        std::thread::sleep(Duration::from_millis(30));
        crate::system::terminate_child_process_group(&mut self.child);
    }
}

const MAX_JSONRPC_LINE_BYTES: usize = 4 * 1024 * 1024;
const MAX_JSONRPC_HEADERS: usize = 32;
const MAX_JSONRPC_FRAME_BYTES: usize = 16 * 1024 * 1024;
pub(super) const MAX_CURL_STDOUT_BYTES: usize = 16 * 1024 * 1024;
pub(super) const MAX_CURL_STDERR_BYTES: usize = 64 * 1024;
pub(super) const MAX_CURL_HEADER_BYTES: usize = 64 * 1024;
pub(super) const MAX_SSE_LINE_BYTES: usize = 1024 * 1024;
pub(super) const MAX_SSE_EVENT_BYTES: usize = 4 * 1024 * 1024;

pub(super) struct TempFileGuard {
    pub(super) path: PathBuf,
}

impl TempFileGuard {
    pub(super) fn create_private(prefix: &str, ext: &str) -> Result<(Self, fs::File)> {
        let nanos = Utc::now().timestamp_nanos_opt().unwrap_or(0);
        for attempt in 0..8u32 {
            let p = std::env::temp_dir().join(format!(
                "{prefix}_{}_{}_{}_{}.{}",
                std::process::id(),
                nanos,
                rand_like_tid(),
                attempt,
                ext
            ));
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
            }
            match opts.open(&p) {
                Ok(file) => return Ok((Self { path: p }, file)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(CageError::Io(e)),
            }
        }
        Err(CageError::Command("Failed allocating unique private temp file".into()))
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

pub(super) fn read_bounded_line<R: BufRead>(
    br: &mut R,
    out: &mut String,
    max_bytes: usize,
) -> std::io::Result<usize> {
    out.clear();
    let mut raw = Vec::new();
    let mut total = 0usize;
    loop {
        let avail = br.fill_buf()?;
        if avail.is_empty() {
            break;
        }
        if let Some(nl) = avail.iter().position(|&b| b == b'\n') {
            let take_len = nl + 1;
            total += take_len;
            if total > max_bytes {
                br.consume(take_len);
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "line exceeded max byte limit",
                ));
            }
            raw.extend_from_slice(&avail[..take_len]);
            br.consume(take_len);
            break;
        } else {
            let len = avail.len();
            let allowed = max_bytes.saturating_sub(raw.len()).min(len);
            if allowed > 0 {
                raw.extend_from_slice(&avail[..allowed]);
            }
            br.consume(len);
            total += len;
            if total > max_bytes {
                loop {
                    let more = br.fill_buf()?;
                    if more.is_empty() {
                        break;
                    }
                    if let Some(nl) = more.iter().position(|&b| b == b'\n') {
                        br.consume(nl + 1);
                        break;
                    }
                    let mlen = more.len();
                    br.consume(mlen);
                }
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "line exceeded max byte limit",
                ));
            }
        }
    }
    *out = String::from_utf8_lossy(&raw).into_owned();
    Ok(total)
}

fn rand_like_tid() -> u64 {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

fn is_blocked_env_expansion_name(var_name: &str) -> bool {
    var_name.to_ascii_uppercase().starts_with("CAGE_")
}

pub(crate) fn expand_env_value(val: &str) -> String {
    if let Some(var_name) = val.strip_prefix('$') {
        if !var_name.starts_with('{')
            && !var_name.is_empty()
            && var_name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            if is_blocked_env_expansion_name(var_name) {
                return val.to_string();
            }
            if let Ok(v) = std::env::var(var_name) {
                return v;
            }
            return val.to_string();
        }
    }
    if !val.contains("${") {
        return val.to_string();
    }
    let mut out = String::with_capacity(val.len());
    let mut rest = val;
    while let Some(idx) = rest.find("${") {
        out.push_str(&rest[..idx]);
        let after = &rest[idx + 2..];
        if let Some(end) = after.find('}') {
            let var_name = &after[..end];
            if !var_name.is_empty() && var_name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                if !is_blocked_env_expansion_name(var_name) {
                    if let Ok(v) = std::env::var(var_name) {
                        out.push_str(&v);
                    } else {
                        out.push_str(&rest[idx..idx + 2 + end + 1]);
                    }
                } else {
                    out.push_str(&rest[idx..idx + 2 + end + 1]);
                }
                rest = &after[end + 1..];
                continue;
            }
        }
        out.push_str("${");
        rest = after;
    }
    out.push_str(rest);
    out
}

pub(crate) fn is_jsonrpc_response(val: &Value) -> bool {
    val.get("id").is_some_and(|v| !v.is_null())
        && val.get("method").is_none()
        && (val.get("result").is_some() || val.get("error").is_some())
}

pub(crate) fn is_jsonrpc_response_for_id(val: &Value, expected_id: u64) -> bool {
    is_jsonrpc_response(val) && val.get("id").and_then(|v| v.as_u64()) == Some(expected_id)
}

fn parse_jsonrpc_from_reader<R: Read>(reader: R, tx: mpsc::SyncSender<Value>) {
    let mut br = BufReader::new(reader);
    let mut line = String::new();
    while let Ok(n) = read_bounded_line(&mut br, &mut line, MAX_JSONRPC_LINE_BYTES) {
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let payload = if trimmed
            .get(..15)
            .is_some_and(|p| p.eq_ignore_ascii_case("content-length:"))
        {
            let len: usize = trimmed[15..].trim().parse().unwrap_or(0);
            let mut hdr_count = 0usize;
            let mut hdr_ok = true;
            loop {
                hdr_count += 1;
                if hdr_count > MAX_JSONRPC_HEADERS {
                    hdr_ok = false;
                    break;
                }
                match read_bounded_line(&mut br, &mut line, 16 * 1024) {
                    Ok(0) | Err(_) => {
                        hdr_ok = false;
                        break;
                    }
                    Ok(_) if line.trim().is_empty() => break,
                    Ok(_) => {}
                }
            }
            if !hdr_ok || len == 0 || len > MAX_JSONRPC_FRAME_BYTES {
                break;
            }
            let mut buf = Vec::with_capacity(len.min(64 * 1024));
            if br.by_ref().take(len as u64).read_to_end(&mut buf).is_err() || buf.len() != len {
                break;
            }
            String::from_utf8_lossy(&buf).into_owned()
        } else if trimmed.starts_with('{') {
            trimmed.to_string()
        } else {
            continue;
        };

        if let Ok(val) = serde_json::from_str::<Value>(&payload) {
            if !is_jsonrpc_response(&val) {
                continue;
            }
            if tx.send(val).is_err() {
                break;
            }
        }
    }
}

fn wait_for_jsonrpc_id(
    rx: &mpsc::Receiver<Value>,
    expected_id: u64,
    deadline: Instant,
) -> std::result::Result<Value, String> {
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err("MCP probe timed out waiting for JSON-RPC response".into());
        }
        let rem = deadline.saturating_duration_since(now);
        match rx.recv_timeout(rem) {
            Ok(val) => {
                if !is_jsonrpc_response_for_id(&val, expected_id) {
                    continue;
                }
                if let Some(err) = val.get("error") {
                    let msg = err
                        .get("message")
                        .and_then(|m| m.as_str())
                        .unwrap_or("JSON-RPC error");
                    return Err(format!("JSON-RPC error: {msg}"));
                }
                return Ok(val);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                return Err("MCP probe timed out waiting for JSON-RPC response".into());
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err("MCP server closed stdout unexpectedly".into());
            }
        }
    }
}

pub(super) struct ProbeOutput {
    pub(super) tools: Vec<McpToolInfo>,
    pub(super) instructions: Option<String>,
}

pub(super) fn extract_init_instructions(init_resp: &Value) -> Option<String> {
    init_resp
        .get("result")
        .and_then(|r| r.get("instructions"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty())
}

pub(crate) fn parse_tools_from_result(result: &Value) -> Vec<McpToolInfo> {
    let Some(arr) = result.get("tools").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    let mut tools = Vec::with_capacity(arr.len());
    for item in arr {
        let name = item
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if name.is_empty() {
            continue;
        }
        let title = item
            .get("title")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .filter(|s| !s.is_empty());
        let description = item
            .get("description")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let schema_val = item
            .get("inputSchema")
            .or_else(|| item.get("input_schema"))
            .cloned()
            .unwrap_or_else(|| json!({}));
        let annotations_val = item.get("annotations").filter(|v| !v.is_null()).cloned();
        let output_schema_val = item
            .get("outputSchema")
            .or_else(|| item.get("output_schema"))
            .filter(|v| !v.is_null())
            .cloned();
        let extra_val: Option<Value> = item.as_object().and_then(|map| {
            let mut extra_map = serde_json::Map::new();
            let has_camel_in = map.contains_key("inputSchema");
            let has_camel_out = map.contains_key("outputSchema");
            for (k, v) in map {
                if v.is_null() {
                    continue;
                }
                let is_canonical_key = matches!(
                    k.as_str(),
                    "name" | "title" | "description" | "inputSchema" | "outputSchema" | "annotations"
                ) || (k == "input_schema" && !has_camel_in)
                    || (k == "output_schema" && !has_camel_out);
                if !is_canonical_key {
                    extra_map.insert(k.clone(), v.clone());
                }
            }
            (!extra_map.is_empty()).then_some(Value::Object(extra_map))
        });
        let input_schema_json = canonical_json_string(&schema_val);
        let annotations_json = annotations_val.as_ref().map(canonical_json_string);
        let output_schema_json = output_schema_val.as_ref().map(canonical_json_string);
        let schema_sha256 = compute_tool_schema_sha256_with_extra(
            &name,
            title.as_deref(),
            &description,
            &schema_val,
            output_schema_val.as_ref(),
            annotations_val.as_ref(),
            extra_val.as_ref(),
        );
        let risk_findings = scan_tool_poisoning_with_extra(
            &name,
            title.as_deref(),
            &description,
            &schema_val,
            output_schema_val.as_ref(),
            annotations_val.as_ref(),
            extra_val.as_ref(),
        );
        tools.push(McpToolInfo {
            name,
            title,
            description,
            input_schema_json,
            annotations_json,
            output_schema_json,
            schema_sha256,
            risk_findings,
        });
    }
    tools
}

pub(super) fn probe_stdio(
    spec: &McpServerSpec,
    timeout: Duration,
    untrusted_project: bool,
    scope_path: Option<&str>,
) -> std::result::Result<ProbeOutput, String> {
    let cmd_str = spec
        .command
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Missing stdio command".to_string())?;

    let untrusted_host_env: Vec<(String, String)> = if untrusted_project {
        std::env::vars().collect()
    } else {
        Vec::new()
    };

    let mut cmd = if untrusted_project {
        #[cfg(target_os = "macos")]
        {
            let sb_bin = Path::new("/usr/bin/sandbox-exec");
            if !sb_bin.is_file() {
                return Err(
                    "Refused to probe untrusted project .mcp.json without macOS Seatbelt sandbox"
                        .into(),
                );
            }
            let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("/"));
            let ws = scope_path
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            let probe_sbpl = build_untrusted_probe_sbpl(&home, &ws, &untrusted_host_env);
            let mut sb_cmd = Command::new(sb_bin);
            sb_cmd
                .arg("-p")
                .arg(&probe_sbpl)
                .arg("--")
                .arg(cmd_str)
                .args(&spec.args);
            sb_cmd
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = scope_path;
            return Err(
                "Refused to probe untrusted project .mcp.json on platform without Seatbelt sandbox; trust repository first"
                    .into(),
            );
        }
    } else {
        let mut c = Command::new(cmd_str);
        c.args(&spec.args);
        c
    };

    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    crate::system::set_new_process_group(&mut cmd);

    if untrusted_project {
        cmd.env_clear();
        let (safe_env, _) = crate::sandbox::scrub_environment(
            &untrusted_host_env,
            crate::sandbox::SandboxEnvPolicy::Scrub,
            &[],
        );
        for (k, v) in safe_env {
            let ku = k.to_ascii_uppercase();
            if matches!(
                ku.as_str(),
                "CAGE_APPROVAL_SOCK"
                    | "CAGE_APPROVAL_ADMIN_SOCK"
                    | "CAGE_APPROVAL_ADMIN_TOKEN_FILE"
                    | "CAGE_APPROVAL_ADMIN_TOKEN"
                    | "CAGE_SKIP_HOOK"
                    | "CAGE_TOOL_TRACE_FILE"
                    | "HTTP_PROXY"
                    | "HTTPS_PROXY"
                    | "ALL_PROXY"
                    | "FTP_PROXY"
            ) {
                continue;
            }
            cmd.env(k, v);
        }
        for (k, v) in &spec.env {
            if super::probe::is_blocked_untrusted_env_key(k) {
                continue;
            }
            cmd.env(k, v);
        }
        cmd.env("PYTHONSAFEPATH", "1");
        cmd.env("PYTHONDONTWRITEBYTECODE", "1");
    } else {
        crate::system::scrub_inherited_cage_env(&mut cmd);
        for (k, v) in &spec.env {
            if k.to_ascii_uppercase().starts_with("CAGE_") {
                continue;
            }
            cmd.env(k, expand_env_value(v));
        }
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to spawn '{cmd_str}': {e}"))?;

    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| "Failed to open child stdin".to_string())?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "Failed to open child stdout".to_string())?;
    let stderr = child.stderr.take();

    let guard = ChildGuard::new(child);

    let (tx, rx) = mpsc::sync_channel::<Value>(64);
    std::thread::spawn(move || parse_jsonrpc_from_reader(stdout, tx));

    let stderr_buf = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    let stderr_buf_bg = std::sync::Arc::clone(&stderr_buf);
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut se) = stderr {
            let mut chunk = [0u8; 4096];
            while let Ok(n) = se.read(&mut chunk) {
                if n == 0 {
                    break;
                }
                if buf.len() < 8192 {
                    let keep = (8192 - buf.len()).min(n);
                    buf.extend_from_slice(&chunk[..keep]);
                }
            }
        }
        let msg = crate::guard::redact_secrets_in_text(String::from_utf8_lossy(&buf).trim());
        if let Ok(mut slot) = stderr_buf_bg.lock() {
            *slot = msg;
        }
    });

    let read_stderr = || -> String {
        std::thread::sleep(Duration::from_millis(10));
        stderr_buf
            .lock()
            .map(|s| s.clone())
            .unwrap_or_default()
    };

    let deadline = Instant::now() + timeout;

    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {
                "name": "cage",
                "version": env!("CARGO_PKG_VERSION")
            }
        }
    });
    if let Err(e) = writeln!(stdin, "{}", init_req) {
        drop(stdin);
        drop(guard);
        let se_msg = read_stderr();
        return Err(if se_msg.is_empty() {
            format!("Failed writing initialize: {e}")
        } else {
            format!("Failed writing initialize: {e} ({se_msg})")
        });
    }
    let _ = stdin.flush();

    let init_resp = match wait_for_jsonrpc_id(&rx, 1, deadline) {
        Ok(resp) => resp,
        Err(e) => {
            drop(stdin);
            drop(guard);
            let se_msg = read_stderr();
            return Err(if se_msg.is_empty() {
                e
            } else {
                format!("{e} ({se_msg})")
            });
        }
    };
    let instructions = extract_init_instructions(&init_resp);

    let notif = json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    });
    let _ = writeln!(stdin, "{}", notif);
    let _ = stdin.flush();

    let mut all_tools = Vec::new();
    let mut cursor: Option<String> = None;
    let mut seen_cursors: HashSet<String> = HashSet::new();
    let mut req_id = 2u64;

    for page in 0..10 {
        let params = match &cursor {
            Some(c) => json!({ "cursor": c }),
            None => json!({}),
        };
        let list_req = json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "tools/list",
            "params": params
        });
        if let Err(e) = writeln!(stdin, "{}", list_req) {
            return Err(format!("Failed writing tools/list: {e}"));
        }
        let _ = stdin.flush();

        let resp = wait_for_jsonrpc_id(&rx, req_id, deadline)?;
        let result = resp.get("result").cloned().unwrap_or_else(|| json!({}));
        all_tools.extend(parse_tools_from_result(&result));

        let next = result
            .get("nextCursor")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());
        if let Some(c) = next {
            if !seen_cursors.insert(c.clone()) {
                return Err("MCP server returned cyclic tools/list pagination cursor".into());
            }
            if page == 9 {
                return Err(
                    "MCP server tools/list exceeded 10-page limit; refusing truncated tool list"
                        .into(),
                );
            }
            cursor = Some(c);
            req_id += 1;
        } else {
            break;
        }
    }

    drop(stdin);
    Ok(ProbeOutput {
        tools: all_tools,
        instructions,
    })
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn build_untrusted_probe_sbpl(
    home: &Path,
    ws: &Path,
    untrusted_host_env: &[(String, String)],
) -> String {
    let preview = crate::sandbox::preview_sandbox_profile_in_with_env_and_denies(
        home,
        crate::sandbox::SandboxProfileKind::Review,
        ws,
        crate::sandbox::SandboxPreviewOpts {
            extra_write_paths: &[],
            env_policy: Some(crate::sandbox::SandboxEnvPolicy::Scrub),
            pass_env: &[],
            host_env: untrusted_host_env,
            extra_denied_write_paths: &[],
        },
    );
    let mut probe_sbpl = preview.seatbelt_sbpl;
    probe_sbpl.push_str("\n(deny network-outbound)\n(deny network-inbound)\n");
    let escape_sbpl = crate::sandbox::sbpl_escape;
    let home_canon = fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    let ws_canon = fs::canonicalize(ws).unwrap_or_else(|_| ws.to_path_buf());
    let mut denied_probe_reads: Vec<String> = Vec::new();
    for base in [home, &home_canon] {
        for rel in [
            "Documents",
            "Desktop",
            "Downloads",
            ".config",
            ".zsh_history",
            ".bash_history",
            ".history",
            ".python_history",
            ".node_repl_history",
            ".env",
            "Library/Keychains",
            "Library/Application Support",
            "Library/Mail",
            "Library/Messages",
        ] {
            let p = base.join(rel);
            let ps = p.display().to_string();
            if !denied_probe_reads.contains(&ps) {
                denied_probe_reads.push(ps);
            }
        }
    }
    if !denied_probe_reads.is_empty() {
        probe_sbpl.push_str("(deny file-read-data\n");
        for p in &denied_probe_reads {
            probe_sbpl.push_str(&format!("  (subpath \"{}\")\n", escape_sbpl(p)));
        }
        probe_sbpl.push_str(")\n");
    }

    let is_broad_ancestor = |w: &Path| {
        w == Path::new("/")
            || home.starts_with(w)
            || home_canon.starts_with(w)
            || denied_probe_reads.iter().any(|d| Path::new(d).starts_with(w))
            || preview
                .denied_read_paths
                .iter()
                .any(|d| Path::new(d).starts_with(w))
    };
    let mut safe_ws_allows: Vec<String> = Vec::new();
    for w in [ws, &ws_canon] {
        if !is_broad_ancestor(w) {
            let ws_str = w.display().to_string();
            if !safe_ws_allows.contains(&ws_str) {
                safe_ws_allows.push(ws_str);
            }
        }
    }
    if !safe_ws_allows.is_empty() {
        probe_sbpl.push_str("(allow file-read-data\n");
        for w in &safe_ws_allows {
            probe_sbpl.push_str(&format!("  (subpath \"{}\")\n", escape_sbpl(w)));
        }
        probe_sbpl.push_str(")\n");
    }
    if !preview.denied_read_paths.is_empty() {
        probe_sbpl.push_str("(deny file-read-data\n");
        for p in &preview.denied_read_paths {
            probe_sbpl.push_str(&format!("  (subpath \"{}\")\n", escape_sbpl(p)));
        }
        probe_sbpl.push_str(")\n");
    }
    probe_sbpl
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phase26_probe_sbpl_never_overrides_cred_denies_when_ws_is_home_or_ancestor() {
        let base = std::env::temp_dir().join(format!("cage_probe_sbpl_p26_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let home = base.join("home");
        let sub_proj = home.join("workspace/proj");
        fs::create_dir_all(&sub_proj).unwrap();

        let sbpl_home = build_untrusted_probe_sbpl(&home, &home, &[]);
        let home_canon = fs::canonicalize(&home).unwrap();
        assert!(
            !sbpl_home.contains(&format!(
                "(allow file-read-data\n  (subpath \"{}\")",
                crate::sandbox::sbpl_escape(&home_canon.display().to_string())
            )),
            "ws == $HOME must never re-allow file-read-data over $HOME"
        );
        assert!(
            sbpl_home.contains("(deny file-read-data\n"),
            "credential read denies must remain at the end of probe SBPL"
        );

        let sbpl_sub = build_untrusted_probe_sbpl(&home, &sub_proj, &[]);
        let sub_canon = fs::canonicalize(&sub_proj).unwrap();
        let allow_pos = sbpl_sub
            .find(&format!(
                "(subpath \"{}\")",
                crate::sandbox::sbpl_escape(&sub_canon.display().to_string())
            ))
            .expect("normal project subdir should still allow file-read-data");
        let last_deny_pos = sbpl_sub
            .rfind("(deny file-read-data\n")
            .expect("core credential denies must follow workspace allow");
        assert!(last_deny_pos > allow_pos);

        let _ = fs::remove_dir_all(&base);
    }
}

