use crate::guard::redact_secrets_in_text;
use crate::memory::{collect_all_raw_docs_for_project, stable_hash};
use crate::memory_fix::{
    backup_base_dir, promote_candidate_with_optional_sync_in, with_state_file_lock,
};
use crate::{CageError, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::Instant;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryCandidate {
    pub id: String,
    /// "constraint" | "decision" | "gotcha" | "architecture" | "command"
    pub category: String,
    pub title: String,
    pub suggested_line: String,
    pub source_agent: String,
    pub source_session: String,
    pub source_timestamp: Option<String>,
    pub evidence_excerpt: String,
    /// "high" | "medium"
    pub confidence: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CandidateHarvestResult {
    pub project_path: String,
    /// "deterministic" | "ai"
    pub mode: String,
    pub sessions_scanned: usize,
    pub candidates: Vec<MemoryCandidate>,
    pub model_used: Option<String>,
    pub latency_ms: u64,
    #[serde(default)]
    pub fallback_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CandidateApproveResult {
    pub ok: bool,
    pub candidate_id: String,
    pub target_rel_path: String,
    pub synced_files: Vec<String>,
    pub undo_id: Option<String>,
    pub message: String,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub(super) struct CandidateStateStore {
    /// candidate_id -> "approved" | "dismissed"
    #[serde(default)]
    decisions: HashMap<String, String>,
    /// Recently harvested candidate_id -> suggested_line (allows CLI `--approve <id>` on AI candidates)
    #[serde(default)]
    cached_lines: HashMap<String, String>,
    /// AI-synthesized candidate_id -> underlying deterministic source candidate IDs (prevents resurrection)
    #[serde(default)]
    source_links: HashMap<String, Vec<String>>,
}

pub(super) fn state_store_path() -> Option<PathBuf> {
    dirs::home_dir().map(|h| h.join(".config/cage/memory_candidates_state.json"))
}

pub(super) fn load_state_in(path: &Path) -> CandidateStateStore {
    load_state_strict_in(path).unwrap_or_default()
}

pub(super) fn load_state_strict_in(path: &Path) -> Result<CandidateStateStore> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(CageError::SafetyBlocked(format!(
                    "拒绝读取符号链接或非常规候选状态文件：{}",
                    path.display()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(CandidateStateStore::default());
        }
        Err(e) => return Err(CageError::Io(e)),
    }
    let raw = crate::system::read_file_capped_nofollow(path, 4 * 1024 * 1024).ok_or_else(|| {
        CageError::Command(format!("无法读取候选状态文件或超出上限：{}", path.display()))
    })?;
    serde_json::from_str::<CandidateStateStore>(&raw).map_err(|e| {
        CageError::Command(format!("候选状态文件 JSON 损坏，已中止写入以防覆盖：{e}"))
    })
}

pub(super) fn save_state_in(path: &Path, store: &CandidateStateStore) -> Result<()> {
    let body = format!("{}\n", serde_json::to_string_pretty(store)?);
    crate::config::write_private_atomic_file(path, body.as_bytes())
}

/// Look up a recently harvested candidate's suggested Markdown line (covers both deterministic & AI harvest runs).
pub fn lookup_cached_candidate_line(candidate_id: &str) -> Option<String> {
    let path = state_store_path()?;
    with_state_file_lock(&path, || {
        let store = load_state_in(&path);
        Ok(store.cached_lines.get(candidate_id).cloned())
    })
    .ok()
    .flatten()
}

pub(super) fn persist_harvested_candidates_in(path: &Path, candidates: &[MemoryCandidate]) {
    if candidates.is_empty() {
        return;
    }
    let _ = with_state_file_lock(path, || {
        let mut store = load_state_strict_in(path)?;
        let mut keep_keys: HashSet<String> = HashSet::new();
        for c in candidates {
            if store.decisions.contains_key(&c.id) {
                continue;
            }
            store
                .cached_lines
                .insert(c.id.clone(), c.suggested_line.clone());
            if !c.source_ids.is_empty() {
                store
                    .source_links
                    .insert(c.id.clone(), c.source_ids.clone());
            }
            keep_keys.insert(c.id.clone());
        }
        store
            .cached_lines
            .retain(|k, _| store.decisions.get(k).map(String::as_str) != Some("approved"));
        if store.cached_lines.len() > 256 {
            let excess = store.cached_lines.len() - 256;
            let mut evictable: Vec<String> = store
                .cached_lines
                .keys()
                .filter(|k| !keep_keys.contains(*k))
                .cloned()
                .collect();
            evictable.sort();
            for k in evictable.into_iter().take(excess) {
                store.cached_lines.remove(&k);
            }
        }
        if store.source_links.len() > 512 {
            let excess = store.source_links.len() - 512;
            let mut evictable: Vec<String> = store
                .source_links
                .keys()
                .filter(|k| !keep_keys.contains(*k) && !store.decisions.contains_key(*k))
                .cloned()
                .collect();
            evictable.sort();
            for k in evictable.into_iter().take(excess) {
                store.source_links.remove(&k);
            }
        }
        save_state_in(path, &store)
    });
}


mod apply;
mod extract;
mod harvest;

#[cfg(test)]
mod tests;

pub use apply::{
    approve_memory_candidate, approve_memory_candidate_with_options, dismiss_memory_candidate,
    restore_memory_candidate,
};
#[cfg(test)]
pub(crate) use apply::{
    approve_memory_candidate_in, approve_memory_candidate_in_with_bak, dismiss_memory_candidate_in,
    ApproveCandidateRequest,
};
pub(crate) use apply::revert_candidate_approval;
pub(crate) use extract::strip_injected_xml_blocks;
pub use harvest::harvest_session_memory_candidates;
