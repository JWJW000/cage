mod repo_trust;
mod skills;
#[cfg(test)]
mod tests;

pub use repo_trust::{audit_repo_trust, scrub_repo_local_settings};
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

pub(super) fn read_text_safe_in_root(path: &Path, root: &Path) -> Option<String> {
    let _meta = fs::symlink_metadata(path).ok()?;
    // Always verify canonical containment (guards against symlinked ancestor dirs such as `.claude -> /outside`)
    let canon = fs::canonicalize(path).ok()?;
    let root_canon = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    if !canon.starts_with(&root_canon) {
        return None;
    }
    let real_meta = fs::metadata(&canon).ok()?;
    if !real_meta.is_file() || real_meta.len() > MAX_AUDIT_FILE_BYTES {
        return None;
    }
    fs::read_to_string(&canon).ok()
}


pub(super) fn read_head_bytes_safe(path: &Path, max_bytes: usize) -> Option<Vec<u8>> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let mut f = fs::File::open(path).ok()?;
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

pub(super) fn read_text_lossy_safe_in_root(path: &Path, root: &Path) -> Option<(String, bool)> {
    let _meta = fs::symlink_metadata(path).ok()?;
    let canon = fs::canonicalize(path).ok()?;
    let root_canon = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    if !canon.starts_with(&root_canon) {
        return None;
    }
    let real_meta = fs::metadata(&canon).ok()?;
    if !real_meta.is_file() {
        return None;
    }
    let oversized = real_meta.len() > MAX_AUDIT_FILE_BYTES;
    let f = fs::File::open(&canon).ok()?;
    let mut buf = Vec::with_capacity((real_meta.len().min(MAX_AUDIT_FILE_BYTES) as usize).min(65536));
    f.take(MAX_AUDIT_FILE_BYTES).read_to_end(&mut buf).ok()?;
    Some((String::from_utf8_lossy(&buf).into_owned(), oversized))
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

