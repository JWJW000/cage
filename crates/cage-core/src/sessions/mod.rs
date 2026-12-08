mod agents;
mod handoff;
mod parsers;
mod procs;
mod scan;
#[cfg(test)]
mod tests;

pub use agents::{detect_installed_coding_agents, CodingAgentInfo};
pub use handoff::{
    build_resume_command, default_handoff_path, generate_session_handoff,
    launch_handoff_for_worktree, HandoffLaunchOptions, HandoffLaunchResult,
};
pub use parsers::invalidate_sessions_cache;
pub use procs::{
    classify_running_agent, focus_live_session, terminate_live_session,
    terminate_live_session_checked,
};
pub(crate) use procs::classify_running_agent_argv;
pub use scan::{scan_live_sessions, scan_live_sessions_cached};
#[cfg(test)]
pub(crate) use handoff::{build_resume_command_in, generate_session_handoff_in};
#[cfg(test)]
pub(crate) use scan::scan_live_sessions_in;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveAgentSession {
    pub id: String,
    pub agent_id: String,
    pub agent_name: String,
    pub project_name: String,
    pub project_path: String,
    /// "waiting_approval" | "working" | "stalled" | "idle"
    pub state: String,
    pub model: Option<String>,
    pub last_tool: Option<String>,
    pub git_branch: Option<String>,
    pub attention_message: Option<String>,
    pub last_activity_at: String,
    pub active_duration_secs: u64,
    pub idle_secs: u64,
    pub turns: u32,
    pub context_tokens: u64,
    pub context_limit_tokens: u64,
    pub context_pct: u8,
    pub pid: Option<u32>,
    #[serde(default)]
    pub start_time: Option<u64>,
    pub memory_bytes: u64,
    #[serde(default)]
    pub session_cost_usd: f64,
    #[serde(default)]
    pub cache_hit_pct: u8,
    #[serde(default)]
    pub transcript_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveSessionsReport {
    pub generated_at: DateTime<Utc>,
    pub working_count: usize,
    pub waiting_count: usize,
    pub stalled_count: usize,
    pub total_count: usize,
    pub sessions: Vec<LiveAgentSession>,
}

#[derive(Debug, Clone)]
pub(crate) struct RunningAgentProc {
    pub agent_id: String,
    pub agent_name: String,
    pub pid: u32,
    pub start_time: u64,
    pub cwd: Option<String>,
    pub memory_bytes: u64,
    pub uptime_secs: u64,
}


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionHandoffReport {
    pub session_id: String,
    pub source_agent: String,
    pub target_agent: String,
    pub project_name: String,
    pub project_path: String,
    pub branch: Option<String>,
    pub goal_summary: String,
    pub touched_files: Vec<String>,
    pub recent_errors: Vec<String>,
    pub git_status_short: Vec<String>,
    pub prompt_markdown: String,
    pub char_count: usize,
    pub written_path: Option<String>,
    pub redacted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResumePlan {
    pub session_id: String,
    pub agent_id: String,
    pub cwd: String,
    pub argv: Vec<String>,
    pub shell_command: String,
    pub supported: bool,
    pub note: String,
}

