mod keys;
mod parser;
mod writer;

use serde::{Deserialize, Serialize};

pub use keys::{
    bastion_keys_dir, delete_managed_ssh_key, delete_managed_ssh_key_in,
    import_private_key_content, import_private_key_content_in, import_private_key_file,
    scan_local_ssh_keys, scan_local_ssh_keys_in,
};
pub(crate) use keys::is_private_key_encrypted_fast;
pub use parser::{
    deduplicate_ssh_config_hosts, default_ssh_config_path, parse_default_ssh_config,
    parse_ssh_config_file,
};
pub use writer::{
    delete_ssh_config_host, delete_ssh_config_host_at, read_ssh_config_raw,
    resolve_target_config_path_in, upsert_ssh_config_host, upsert_ssh_config_host_at,
    write_ssh_config_raw,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalSshKeyInfo {
    pub name: String,
    pub path: String,
    pub pub_path: Option<String>,
    pub key_type: String,
    pub fingerprint: Option<String>,
    pub encrypted: bool,
    pub permissions_ok: bool,
    #[serde(default)]
    pub managed: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SshConfigHostInput {
    /// Existing alias when updating; None when appending a new Host block
    pub original_alias: Option<String>,
    /// Optional explicit file path (e.g. an Include file); defaults to ~/.ssh/config
    pub config_file: Option<String>,
    pub alias: String,
    pub hostname: String,
    pub port: u16,
    pub username: String,
    pub identity_file: Option<String>,
    pub proxy_jump: Option<String>,
    pub keepalive_secs: Option<u64>,
    #[serde(default)]
    pub forward_agent: Option<bool>,
}
