use super::err_to_ipc;
use bastion_core::keychain;
use bastion_core::ssh_config::{self, SshConfigHostInput};
use bastion_core::vault::{self, BastionSettings, CommandSnippet, HostProfile, TunnelSpec};
use bastion_core::{load_workspace_bootstrap, BastionError, WorkspaceBootstrap};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SshConfigKeychainAction {
    Noop,
    Clear {
        keys: Vec<String>,
    },
    SaveNew {
        new_key: String,
        delete_old_key: Option<String>,
    },
    Migrate {
        old_key: String,
        new_key: String,
    },
}

pub(crate) fn ssh_config_keychain_key(alias: &str) -> Option<String> {
    let trimmed = alias.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(format!("ssh-config::{trimmed}"))
    }
}

pub(crate) fn plan_ssh_config_keychain_sync(
    original_alias: Option<&str>,
    new_alias: &str,
    password: Option<&str>,
    clear_password: bool,
) -> SshConfigKeychainAction {
    let old_key = original_alias.and_then(ssh_config_keychain_key);
    let Some(new_key) = ssh_config_keychain_key(new_alias) else {
        return SshConfigKeychainAction::Noop;
    };

    if clear_password {
        let mut keys = vec![new_key.clone()];
        if let Some(ok) = old_key {
            if ok != new_key {
                keys.push(ok);
            }
        }
        return SshConfigKeychainAction::Clear { keys };
    }

    if let Some(pw) = password {
        if !pw.is_empty() {
            let delete_old_key = old_key.filter(|ok| ok != &new_key);
            return SshConfigKeychainAction::SaveNew {
                new_key,
                delete_old_key,
            };
        }
    }

    if let Some(ok) = old_key {
        if ok != new_key {
            return SshConfigKeychainAction::Migrate {
                old_key: ok,
                new_key,
            };
        }
    }

    SshConfigKeychainAction::Noop
}

#[tauri::command]
pub async fn get_bootstrap() -> Result<WorkspaceBootstrap, String> {
    tokio::task::spawn_blocking(load_workspace_bootstrap)
        .await
        .map_err(|e| err_to_ipc(BastionError::Ssh(format!("加载配置失败: {e}"))))
}

#[tauri::command]
pub async fn upsert_host(
    host: HostProfile,
    password: Option<String>,
    clear_password: Option<bool>,
) -> Result<HostProfile, String> {
    tokio::task::spawn_blocking(move || {
        let saved = vault::upsert_host(host).map_err(err_to_ipc)?;

        if clear_password.unwrap_or(false) {
            let _ = keychain::delete_host_password(&saved.id);
        } else if let Some(pw) = password {
            if !pw.is_empty() {
                keychain::save_host_password(&saved.id, &pw).map_err(err_to_ipc)?;
            }
        }

        let mut out = saved;
        out.has_saved_password = keychain::has_host_password(&out.id);
        Ok(out)
    })
    .await
    .map_err(|e| err_to_ipc(BastionError::Ssh(e.to_string())))?
}

#[tauri::command]
pub async fn delete_host(host_id: String) -> Result<(), String> {
    tokio::task::spawn_blocking(move || {
        vault::delete_host(&host_id).map_err(err_to_ipc)?;
        let _ = keychain::delete_host_password(&host_id);
        Ok(())
    })
    .await
    .map_err(|e| err_to_ipc(BastionError::Ssh(e.to_string())))?
}

#[tauri::command]
pub async fn upsert_ssh_config_host(
    input: SshConfigHostInput,
    password: Option<String>,
    clear_password: Option<bool>,
) -> Result<(), String> {
    tokio::task::spawn_blocking(move || {
        let plan = plan_ssh_config_keychain_sync(
            input.original_alias.as_deref(),
            &input.alias,
            password.as_deref(),
            clear_password.unwrap_or(false),
        );
        ssh_config::upsert_ssh_config_host(&input).map_err(err_to_ipc)?;
        match plan {
            SshConfigKeychainAction::Noop => {}
            SshConfigKeychainAction::Clear { keys } => {
                for key in keys {
                    let _ = keychain::delete_host_password(&key);
                }
            }
            SshConfigKeychainAction::SaveNew {
                new_key,
                delete_old_key,
            } => {
                if let Some(pw) = password.as_deref() {
                    keychain::save_host_password(&new_key, pw).map_err(err_to_ipc)?;
                }
                if let Some(old_key) = delete_old_key {
                    let _ = keychain::delete_host_password(&old_key);
                }
            }
            SshConfigKeychainAction::Migrate { old_key, new_key } => {
                if let Some(existing_pw) = keychain::get_host_password(&old_key) {
                    keychain::save_host_password(&new_key, &existing_pw).map_err(err_to_ipc)?;
                    let _ = keychain::delete_host_password(&old_key);
                }
            }
        }
        Ok(())
    })
    .await
    .map_err(|e| err_to_ipc(BastionError::Ssh(e.to_string())))?
}

#[tauri::command]
pub async fn delete_ssh_config_host(
    alias: String,
    config_file: Option<String>,
) -> Result<bool, String> {
    tokio::task::spawn_blocking(move || {
        let removed =
            ssh_config::delete_ssh_config_host(&alias, config_file.as_deref()).map_err(err_to_ipc)?;
        if removed {
            if let Some(key) = ssh_config_keychain_key(&alias) {
                let _ = keychain::delete_host_password(&key);
            }
        }
        Ok(removed)
    })
    .await
    .map_err(|e| err_to_ipc(BastionError::Ssh(e.to_string())))?
}

#[derive(serde::Serialize)]
pub struct SshConfigRawDoc {
    pub path: String,
    pub content: String,
}

#[tauri::command]
pub async fn read_ssh_config_raw(config_file: Option<String>) -> Result<SshConfigRawDoc, String> {
    tokio::task::spawn_blocking(move || {
        let (path, content) =
            ssh_config::read_ssh_config_raw(config_file.as_deref()).map_err(err_to_ipc)?;
        Ok(SshConfigRawDoc { path, content })
    })
    .await
    .map_err(|e| err_to_ipc(BastionError::Ssh(e.to_string())))?
}

#[tauri::command]
pub async fn write_ssh_config_raw(
    config_file: Option<String>,
    content: String,
) -> Result<(), String> {
    tokio::task::spawn_blocking(move || {
        ssh_config::write_ssh_config_raw(config_file.as_deref(), &content).map_err(err_to_ipc)
    })
    .await
    .map_err(|e| err_to_ipc(BastionError::Ssh(e.to_string())))?
}

#[tauri::command]
pub async fn upsert_tunnel(spec: TunnelSpec) -> Result<TunnelSpec, String> {
    tokio::task::spawn_blocking(move || vault::upsert_tunnel(spec).map_err(err_to_ipc))
        .await
        .map_err(|e| err_to_ipc(BastionError::Ssh(e.to_string())))?
}

#[tauri::command]
pub async fn delete_tunnel(tunnel_id: String) -> Result<(), String> {
    tokio::task::spawn_blocking(move || {
        vault::delete_tunnel(&tunnel_id)
            .map(|_| ())
            .map_err(err_to_ipc)
    })
    .await
    .map_err(|e| err_to_ipc(BastionError::Ssh(e.to_string())))?
}

#[tauri::command]
pub async fn upsert_snippet(snippet: CommandSnippet) -> Result<CommandSnippet, String> {
    tokio::task::spawn_blocking(move || vault::upsert_snippet(snippet).map_err(err_to_ipc))
        .await
        .map_err(|e| err_to_ipc(BastionError::Ssh(e.to_string())))?
}

#[tauri::command]
pub async fn delete_snippet(snippet_id: String) -> Result<(), String> {
    tokio::task::spawn_blocking(move || {
        vault::delete_snippet(&snippet_id)
            .map(|_| ())
            .map_err(err_to_ipc)
    })
    .await
    .map_err(|e| err_to_ipc(BastionError::Ssh(e.to_string())))?
}

#[tauri::command]
pub async fn save_settings(settings: BastionSettings) -> Result<BastionSettings, String> {
    tokio::task::spawn_blocking(move || vault::save_settings(settings).map_err(err_to_ipc))
        .await
        .map_err(|e| err_to_ipc(BastionError::Ssh(e.to_string())))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_config_keychain_key_trims_and_rejects_blank() {
        assert_eq!(ssh_config_keychain_key(""), None);
        assert_eq!(ssh_config_keychain_key("   \t "), None);
        assert_eq!(
            ssh_config_keychain_key("  staging-web  ").as_deref(),
            Some("ssh-config::staging-web")
        );
    }

    #[test]
    fn host_rename_migrates_keychain_when_password_unchanged() {
        let plan = plan_ssh_config_keychain_sync(Some("staging-web"), "staging-api", None, false);
        assert_eq!(
            plan,
            SshConfigKeychainAction::Migrate {
                old_key: "ssh-config::staging-web".into(),
                new_key: "ssh-config::staging-api".into(),
            }
        );

        // Blank password string behaves identically to None (migrates existing secret)
        let plan_empty_pw =
            plan_ssh_config_keychain_sync(Some(" staging-web "), " staging-api ", Some(""), false);
        assert_eq!(plan_empty_pw, plan);
    }

    #[test]
    fn host_rename_with_same_alias_is_noop_without_password_change() {
        assert_eq!(
            plan_ssh_config_keychain_sync(Some("prod"), "  prod ", None, false),
            SshConfigKeychainAction::Noop
        );
        assert_eq!(
            plan_ssh_config_keychain_sync(Some("   "), "prod", None, false),
            SshConfigKeychainAction::Noop
        );
        assert_eq!(
            plan_ssh_config_keychain_sync(Some("old"), "   ", Some("secret"), false),
            SshConfigKeychainAction::Noop
        );
    }

    #[test]
    fn host_rename_with_new_password_saves_new_and_prunes_old() {
        assert_eq!(
            plan_ssh_config_keychain_sync(Some("old-box"), "new-box", Some("s3cr3t"), false),
            SshConfigKeychainAction::SaveNew {
                new_key: "ssh-config::new-box".into(),
                delete_old_key: Some("ssh-config::old-box".into()),
            }
        );
        assert_eq!(
            plan_ssh_config_keychain_sync(Some("same-box"), "same-box", Some("s3cr3t"), false),
            SshConfigKeychainAction::SaveNew {
                new_key: "ssh-config::same-box".into(),
                delete_old_key: None,
            }
        );
    }

    #[test]
    fn host_rename_clear_password_deletes_both_aliases_without_duplicates() {
        assert_eq!(
            plan_ssh_config_keychain_sync(Some("old-box"), "new-box", Some("ignored"), true),
            SshConfigKeychainAction::Clear {
                keys: vec![
                    "ssh-config::new-box".into(),
                    "ssh-config::old-box".into(),
                ],
            }
        );
        assert_eq!(
            plan_ssh_config_keychain_sync(Some("same-box"), "same-box", None, true),
            SshConfigKeychainAction::Clear {
                keys: vec!["ssh-config::same-box".into()],
            }
        );
    }
}
