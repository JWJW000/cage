use super::SandboxEnvPolicy;

fn is_posix_safe_env_key(key: &str) -> bool {
    matches!(
        key,
        "PATH"
            | "HOME"
            | "USER"
            | "LOGNAME"
            | "SHELL"
            | "TERM"
            | "COLORTERM"
            | "LANG"
            | "TMPDIR"
            | "NO_PROXY"
            | "no_proxy"
    ) || key.starts_with("LC_")
}

pub(crate) fn is_secret_env_key_name(key: &str) -> bool {
    let up = key.trim().to_ascii_uppercase();
    if up.is_empty() {
        return false;
    }
    up.ends_with("_KEY")
        || up.ends_with("_APIKEY")
        || up.ends_with("_PWD")
        || up.ends_with("_PAT")
        || up.contains("_SECRET")
        || up.ends_with("SECRET")
        || up.contains("_TOKEN")
        || up.ends_with("TOKEN")
        || up.contains("PASSWORD")
        || up.contains("PASSWD")
        || up.ends_with("_PASSPHRASE")
        || up == "PASSPHRASE"
        || up.ends_with("_COOKIE")
        || up == "COOKIE"
        || up.ends_with("_BEARER")
        || up == "BEARER"
        || up.ends_with("_JWT")
        || up == "JWT"
        || up.contains("CREDENTIAL")
        || up.contains("_AUTH")
        || up.starts_with("AUTH_")
        || up == "AUTHORIZATION"
        || up == "DATABASE_URL"
        || up.ends_with("_DATABASE_URL")
        || up == "REDIS_URL"
        || up.ends_with("_REDIS_URL")
        || up == "DSN"
        || up.ends_with("_DSN")
        || up == "WEBHOOK_URL"
        || up.ends_with("_WEBHOOK_URL")
        || up.ends_with("_CONNECTION_STRING")
        || up.starts_with("AWS_")
        || up.starts_with("AZURE_")
        || up.starts_with("GCP_")
        || up.starts_with("DYLD_")
        || up.starts_with("LD_")
        || up.starts_with("CAGE_")
        || matches!(
            up.as_str(),
            "GOOGLE_APPLICATION_CREDENTIALS"
                | "SSH_AUTH_SOCK"
                | "NPM_TOKEN"
                | "DOCKER_AUTH_CONFIG"
                | "DOCKER_HOST"
                | "GITHUB_TOKEN"
                | "GH_TOKEN"
                | "ANTHROPIC_API_KEY"
                | "OPENAI_API_KEY"
                | "ANTHROPIC_BASE_URL"
                | "OPENAI_BASE_URL"
                | "OPENAI_API_BASE"
                | "GEMINI_API_BASE_URL"
                | "GOOGLE_GEMINI_BASE_URL"
                | "ANTHROPIC_CUSTOM_HEADERS"
                | "NODE_OPTIONS"
                | "NODE_EXTRA_CA_CERTS"
                | "BASH_ENV"
                | "ENV"
                | "ZDOTDIR"
                | "PYTHONPATH"
                | "PYTHONSTARTUP"
                | "PYTHONINSPECT"
                | "PYTHONUSERBASE"
                | "PERL5OPT"
                | "PERL5LIB"
                | "RUBYOPT"
                | "RUBYLIB"
                | "JAVA_TOOL_OPTIONS"
                | "_JAVA_OPTIONS"
                | "JDK_JAVA_OPTIONS"
                | "RUSTC_WRAPPER"
                | "CARGO_BUILD_RUSTC_WRAPPER"
                | "GIT_SSH_COMMAND"
                | "GIT_EXTERNAL_DIFF"
                | "GIT_EXEC_PATH"
                | "GIT_CONFIG_PARAMETERS"
                | "GIT_CONFIG_COUNT"
                | "GIT_TEMPLATE_DIR"
                | "GIT_ASKPASS"
                | "SSH_ASKPASS"
                | "KUBECONFIG"
                | "PGPASSFILE"
                | "NETRC"
                | "CURL_NETRC_FILE"
        )
}

fn is_proxy_env_with_creds(key: &str, value: &str) -> bool {
    let up = key.trim().to_ascii_uppercase();
    (up == "PROXY" || up.ends_with("_PROXY")) && up != "NO_PROXY" && value.contains('@')
}

pub fn scrub_environment(
    env: &[(String, String)],
    policy: SandboxEnvPolicy,
    pass_env: &[String],
) -> (Vec<(String, String)>, Vec<String>) {
    if policy == SandboxEnvPolicy::Inherit {
        return (env.to_vec(), Vec::new());
    }

    let mut kept = Vec::with_capacity(env.len());
    let mut stripped_keys = Vec::new();

    for (k, v) in env {
        let explicitly_passed = pass_env.iter().any(|p| p.trim() == k);
        if explicitly_passed || is_posix_safe_env_key(k) {
            kept.push((k.clone(), v.clone()));
            continue;
        }
        let is_sensitive = is_secret_env_key_name(k)
            || is_proxy_env_with_creds(k, v)
            || !crate::guard::scan_secret_dlp_hits(v).is_empty();
        if is_sensitive {
            if !stripped_keys.contains(k) {
                stripped_keys.push(k.clone());
            }
        } else {
            kept.push((k.clone(), v.clone()));
        }
    }

    stripped_keys.sort();
    (kept, stripped_keys)
}

