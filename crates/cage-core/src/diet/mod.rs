mod analyze;
mod ignore;
#[cfg(test)]
mod tests;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub use analyze::{analyze_context_diet, analyze_context_diet_for_agent};
pub use ignore::apply_claudeignore_diet;

pub(super) const CONTEXT_WINDOW_TOKENS: usize = 200_000;
pub(super) const MAX_INSTRUCTION_READ_BYTES: u64 = 2 * 1024 * 1024;
pub(super) const LARGE_FILE_THRESHOLD_BYTES: u64 = 512 * 1024;
pub(super) const MAX_WALK_ENTRIES: usize = 6_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DietInstructionFile {
    pub path: String,
    pub relative_path: String,
    /// "repo" | "global"
    pub scope: String,
    pub lines: usize,
    pub bytes: u64,
    pub tokens_est: usize,
    pub over_budget: bool,
    pub duplicate_of: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DietMcpItem {
    pub source: String,
    #[serde(default)]
    pub source_id: String,
    pub name: String,
    pub estimated_tokens: u32,
    pub measured: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DietAgentBreakdown {
    pub agent_id: String,
    pub agent_name: String,
    pub instruction_tokens: usize,
    pub mcp_schema_tokens: usize,
    pub skills_tokens: usize,
    pub total_tokens: usize,
    pub budget_pct: f64,
    pub grade: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DietLargeFile {
    pub relative_path: String,
    pub bytes: u64,
    pub suggested_pattern: String,
    pub already_ignored: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DietRecommendation {
    pub id: String,
    /// "high" | "medium" | "low"
    pub priority: String,
    pub title: String,
    pub detail: String,
    pub estimated_savings_tokens: usize,
    /// "claudeignore" | "gateway" | "trim_instructions" | "dedup_instructions"
    pub action_kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContextDietReport {
    pub generated_at: DateTime<Utc>,
    pub project_path: String,
    pub cold_start_tokens_total: usize,
    pub instruction_tokens: usize,
    pub mcp_schema_tokens: usize,
    pub mcp_raw_tokens: usize,
    pub skills_tokens: usize,
    pub context_window_tokens: usize,
    pub context_budget_pct: f64,
    /// "A" | "B" | "C" | "D" | "F"
    pub grade: String,
    pub tool_search_enabled: bool,
    pub instruction_files: Vec<DietInstructionFile>,
    pub heavy_mcp_servers: Vec<DietMcpItem>,
    pub large_unignored_files: Vec<DietLargeFile>,
    pub suggested_claudeignore_patterns: Vec<String>,
    pub recommendations: Vec<DietRecommendation>,
    #[serde(default)]
    pub by_agent: Vec<DietAgentBreakdown>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaudeIgnoreApplyResult {
    pub file_path: String,
    pub dry_run: bool,
    pub added_patterns: Vec<String>,
    pub skipped_patterns: Vec<String>,
}

/// CJK-aware rough token estimator (~3.8 ASCII chars/token, ~1.5 tokens/CJK char).
pub fn estimate_text_tokens(text: &str) -> usize {
    if text.is_empty() {
        return 0;
    }
    let mut ascii_chars = 0usize;
    let mut non_ascii_chars = 0usize;
    for ch in text.chars() {
        if ch.is_ascii() {
            ascii_chars += 1;
        } else {
            non_ascii_chars += 1;
        }
    }
    let est = ((ascii_chars as f64) / 3.8 + (non_ascii_chars as f64) * 1.5).ceil() as usize;
    est.max(1)
}
