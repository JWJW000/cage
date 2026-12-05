mod repo_trust;
mod skills;
#[cfg(test)]
mod tests;

pub use repo_trust::{audit_repo_trust, scrub_repo_local_settings};
pub(crate) use repo_trust::is_strict_local_mcp_url;
pub use skills::{scan_skills_security, sync_skill_to_agents};
#[cfg(test)]
pub(crate) use repo_trust::scrub_repo_local_settings_with_backup_dir;
#[cfg(test)]
pub(crate) use skills::{scan_skills_security_in, sync_skill_to_agents_in};

use crate::audit::Severity;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Read;
use std::path::Path;

pub(super) const MAX_AUDIT_FILE_BYTES: u64 = 1024 * 1024; // 1 MB safety cap against symlink/DoS files

pub(super) enum SafeFileRead {
    NotFound,
    SymlinkEscape,
    NotRegular,
    Ok { text: String, oversized: bool },
}

pub(super) fn read_text_lossy_checked_in_root(path: &Path, root: &Path) -> SafeFileRead {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return SafeFileRead::NotFound,
    };
    let canon = match fs::canonicalize(path) {
        Ok(c) => c,
        Err(_) => {
            return if meta.file_type().is_symlink() {
                SafeFileRead::SymlinkEscape
            } else {
                SafeFileRead::NotFound
            };
        }
    };
    let root_canon = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    if !canon.starts_with(&root_canon) {
        return SafeFileRead::SymlinkEscape;
    }
    let Ok(real_meta) = fs::symlink_metadata(&canon) else {
        return SafeFileRead::NotFound;
    };
    if !real_meta.is_file() {
        return SafeFileRead::NotRegular;
    }
    let Some(f) = crate::system::open_regular_nofollow(&canon) else {
        return SafeFileRead::NotRegular;
    };
    let cap = MAX_AUDIT_FILE_BYTES as usize;
    let mut buf = Vec::with_capacity((real_meta.len().min(MAX_AUDIT_FILE_BYTES) as usize).min(65536));
    if f.take(MAX_AUDIT_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .is_err()
    {
        return SafeFileRead::NotRegular;
    }
    let oversized = buf.len() > cap || real_meta.len() > MAX_AUDIT_FILE_BYTES;
    if buf.len() > cap {
        buf.truncate(cap);
    }
    SafeFileRead::Ok {
        text: String::from_utf8_lossy(&buf).into_owned(),
        oversized,
    }
}

pub(super) fn read_head_bytes_safe(path: &Path, max_bytes: usize) -> Option<Vec<u8>> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let mut f = crate::system::open_regular_nofollow(path)?;
    let mut buf = vec![0u8; max_bytes.min(meta.len() as usize)];
    let n = f.read(&mut buf).ok()?;
    buf.truncate(n);
    Some(buf)
}

pub(super) fn is_compiled_binary_magic(head: &[u8]) -> bool {
    if head.len() < 4 {
        return false;
    }
    matches!(
        &head[..4],
        [0x7f, b'E', b'L', b'F'] // ELF
            | [0xFE, 0xED, 0xFA, 0xCE] // Mach-O 32 BE
            | [0xFE, 0xED, 0xFA, 0xCF] // Mach-O 64 BE
            | [0xCE, 0xFA, 0xED, 0xFE] // Mach-O 32 LE
            | [0xCF, 0xFA, 0xED, 0xFE] // Mach-O 64 LE
            | [0xCA, 0xFE, 0xBA, 0xBE] // Mach-O Fat / Java class
            | [0x00, b'a', b's', b'm'] // WebAssembly
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoTrustFinding {
    pub id: String,
    pub severity: Severity,
    pub category: String,
    pub file: String,
    pub title: String,
    pub detail: String,
    pub remediation: String,
    #[serde(default)]
    pub auto_fixable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoTrustReport {
    pub project_path: String,
    /// "safe" | "caution" | "danger"
    pub trust_level: String,
    pub score: u8,
    pub checked_files: usize,
    pub scrubbable_local_secrets: usize,
    pub findings: Vec<RepoTrustFinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScrubLocalSettingsResult {
    pub file_path: String,
    pub dry_run: bool,
    pub removed_count: usize,
    pub backup_path: Option<String>,
    pub removed_previews: Vec<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkillSecurityFinding {
    pub skill_name: String,
    pub source: String,
    pub path: String,
    pub severity: Severity,
    pub rule_id: String,
    pub category: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkillsSecurityReport {
    pub scanned_skills: usize,
    pub scanned_rules: usize,
    pub critical_count: usize,
    pub high_count: usize,
    pub medium_count: usize,
    pub findings: Vec<SkillSecurityFinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkillSyncResult {
    pub skill_name: String,
    pub source_path: String,
    pub dry_run: bool,
    pub linked_targets: Vec<String>,
    pub skipped_targets: Vec<String>,
    pub message: String,
}

pub(super) fn has_whitespace_inflation(text: &str) -> bool {
    let mut consecutive_blank = 0usize;
    for line in text.lines() {
        if line.trim().is_empty() {
            consecutive_blank += 1;
            if consecutive_blank >= 25 {
                return true;
            }
        } else {
            consecutive_blank = 0;
            let leading_spaces = line.chars().take_while(|c| *c == ' ' || *c == '\t').count();
            if leading_spaces >= 80 {
                return true;
            }
        }
    }
    false
}

