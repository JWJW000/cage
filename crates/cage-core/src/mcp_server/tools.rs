use serde_json::{json, Value};

pub fn mcp_tool_definitions() -> Value {
    json!([
        {
            "name": "list_projects",
            "description": "List local repositories and agent memory projects discovered by Cage on this machine, with trust scores and issue counts.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "get_architecture_map",
            "description": "Return the deterministic Graphify code topology for a local repository: architectural communities, cohesion, God Nodes, undocumented hubs, cross-community bridges, and inline WHY/NOTE rationales.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": {
                        "type": "string",
                        "description": "Absolute path to the local repository root."
                    }
                },
                "required": ["project_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "get_god_nodes",
            "description": "Return the highest-coupling hub files (God Nodes) in a repository ranked by reverse import degree, including exported symbols and undocumented blind spots.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": {
                        "type": "string",
                        "description": "Absolute path to the local repository root."
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 30,
                        "description": "Maximum number of God Nodes to return (default 12)."
                    }
                },
                "required": ["project_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "trace_impact",
            "description": "Trace the multi-hop reverse-dependency blast radius (1-3 hops), outbound dependencies, risk level, and related verified memory rules before modifying a file or symbol.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": {
                        "type": "string",
                        "description": "Absolute path to the local repository root."
                    },
                    "target": {
                        "type": "string",
                        "description": "Relative file path, filename, or exported symbol name (e.g. 'crates/cage-core/src/memory.rs' or 'MemoryOverview')."
                    }
                },
                "required": ["project_path", "target"],
                "additionalProperties": false
            }
        },
        {
            "name": "query_project_memory",
            "description": "Zero-LLM-token bilingual full-section recall across all project memory docs (AGENTS.md, CLAUDE.md, PROJECT_MEMORY.md, Claude/Codex memory, and live code topology) with exact file and line citations.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": {
                        "type": "string",
                        "description": "Absolute path to the local repository root."
                    },
                    "query": {
                        "type": "string",
                        "description": "Natural language question, business keyword, or technical identifier."
                    }
                },
                "required": ["project_path", "query"],
                "additionalProperties": false
            }
        },
        {
            "name": "verify_project_memory",
            "description": "Verify project memory documents against ground-truth repository files, manifests, code symbols, and git state. Returns trust score, fact IDs, file SHA-256 digests, verified constraints, hallucinated paths/symbols, stale docs, cross-doc conflicts, and deterministic fix hints.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": {
                        "type": "string",
                        "description": "Absolute path to the local repository root."
                    },
                    "fresh": {
                        "type": "boolean",
                        "description": "Set true to bypass the in-memory cache and force a fresh scan (default false)."
                    }
                },
                "required": ["project_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "analyze_git_diff_impact",
            "description": "Analyze the aggregated 1-3 hop blast radius, touched God Nodes, related verified memory rules, and potentially stale docs for uncommitted working-tree changes, staged changes, or commits since an optional base_ref.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": {
                        "type": "string",
                        "description": "Absolute path to the local Git repository root."
                    },
                    "base_ref": {
                        "type": "string",
                        "description": "Optional git base ref (e.g. 'main' or 'HEAD~3'). Omit to analyze uncommitted working-tree changes."
                    },
                    "staged": {
                        "type": "boolean",
                        "description": "When true, analyze staged Git changes only (default false)."
                    }
                },
                "required": ["project_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "get_worktree_collisions",
            "description": "Scan parallel Git worktrees across local repositories (or a specific project_path) to detect active multi-agent file collisions, 1-hop dependency overlaps, and missing .env files before editing contested files.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": {
                        "type": "string",
                        "description": "Optional absolute path to a specific Git repository or worktree."
                    }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "search_past_sessions",
            "description": "Cross-agent episodic memory search across past Claude Code, Codex CLI, OpenCode, Gemini CLI, and Cursor session transcripts. Returns DLP-redacted excerpts showing how a problem or module was previously handled.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Keywords, error messages, file names, or concepts to search across past sessions."
                    },
                    "agent": {
                        "type": "string",
                        "description": "Optional agent filter: claude | codex | opencode | gemini | cursor."
                    },
                    "project": {
                        "type": "string",
                        "description": "Optional substring filter on project path."
                    },
                    "days": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 365,
                        "description": "Optional lookback window in days (default 30)."
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 20,
                        "description": "Maximum number of matching sessions to return (default 8)."
                    }
                },
                "required": ["query"],
                "additionalProperties": false
            }
        },
        {
            "name": "list_checkpoints",
            "description": "List Cage shadow Git checkpoints (refs/cage/checkpoints/*) for a local repository so agents or developers can inspect restore points before making risky edits.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": {
                        "type": "string",
                        "description": "Absolute path to the local Git repository."
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 50,
                        "description": "Maximum number of checkpoints to return (default 15)."
                    }
                },
                "required": ["project_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "get_tool_trace_summary",
            "description": "Summarize recent MCP and Agent tool-call latency, error rates, response token volume, and active runaway loop circuit-breaker alerts.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "hours": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 168,
                        "description": "Lookback window in hours (default 24)."
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 50,
                        "description": "Maximum recent events to include (default 15)."
                    }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "analyze_context_diet",
            "description": "Audit a workspace's cold-start AI context token tax across CLAUDE.md/AGENTS.md files, enabled MCP schemas, local skills, and large unignored files.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": {
                        "type": "string",
                        "description": "Absolute path to the local repository root."
                    }
                },
                "required": ["project_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "get_repo_policy",
            "description": "Inspect the effective repository `.cage.toml` security and budget policy (sandbox profile, protected write paths, blocked commands, allowed MCP servers, tool rules, and trust state).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": {
                        "type": "string",
                        "description": "Absolute path to the local repository root."
                    }
                },
                "required": ["project_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "create_checkpoint",
            "description": "Create a non-destructive Cage shadow Git checkpoint (refs/cage/checkpoints/*) before making risky multi-file edits. Deduplicates automatically when working tree is unchanged.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": {
                        "type": "string",
                        "description": "Absolute path to the local Git repository."
                    },
                    "label": {
                        "type": "string",
                        "description": "Short human-readable checkpoint label (e.g. 'before auth refactor')."
                    },
                    "agent": {
                        "type": "string",
                        "description": "Optional agent identifier (default 'mcp')."
                    }
                },
                "required": ["project_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "diff_checkpoint",
            "description": "Compare the current working tree against a saved Cage shadow checkpoint (read-only diff preview and changed file stats).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": {
                        "type": "string",
                        "description": "Absolute path to the local Git repository."
                    },
                    "checkpoint_id": {
                        "type": "string",
                        "description": "Checkpoint ID returned by list_checkpoints or create_checkpoint."
                    }
                },
                "required": ["project_path", "checkpoint_id"],
                "additionalProperties": false
            }
        },
        {
            "name": "run_pre_commit_gate",
            "description": "Run Cage's deterministic pre-commit secret DLP, repo-trust poisoning, and broken memory-reference scanner over staged Git changes before committing.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": {
                        "type": "string",
                        "description": "Absolute path to the local Git repository."
                    },
                    "fail_on_broken_memory": {
                        "type": "boolean",
                        "description": "Hard-block when staged deletes/renames break active memory doc references (default false)."
                    }
                },
                "required": ["project_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "get_session_handoff",
            "description": "Generate a DLP-redacted Markdown handoff brief from a coding session ID (or the most recent session for project_path) to seamlessly transfer context across agents.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "session_id": {
                        "type": "string",
                        "description": "Optional session ID or path; if omitted, uses the most recent session matching project_path."
                    },
                    "project_path": {
                        "type": "string",
                        "description": "Optional repository path used to locate the latest session when session_id is omitted."
                    },
                    "target_agent": {
                        "type": "string",
                        "description": "Target agent format: claude | codex | opencode | cursor | gemini (default 'claude')."
                    }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "refresh_project_memory",
            "description": "Force-evict Cage's memory & code-graph cache for a repository and rebuild a fresh snapshot (optionally writing GRAPH_REPORT.md).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": { "type": "string", "description": "Absolute path to the local repository root." },
                    "write_graph_report": { "type": "boolean", "description": "Write GRAPH_REPORT.md to repo root (default false)." }
                },
                "required": ["project_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "edit_project_memory_line",
            "description": "Safely rewrite a single line in a writable project memory document with automatic backup, Undo Ledger entry, and optional CAS guards (expected_old_line / expected_file_sha256). Defaults to dry_run=true.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": { "type": "string", "description": "Absolute path to the repository root." },
                    "source_path": { "type": "string", "description": "Absolute path to the writable memory Markdown/rule file." },
                    "line_number": { "type": "integer", "minimum": 1, "description": "1-based line number to replace." },
                    "new_line": { "type": "string", "description": "Single-line replacement text (no newlines)." },
                    "expected_old_line": { "type": "string", "description": "Optional CAS guard: exact current line text expected before edit." },
                    "expected_file_sha256": { "type": "string", "description": "Optional CAS guard: expected file SHA-256 hex digest from verify_project_memory." },
                    "dry_run": { "type": "boolean", "description": "Preview diff without modifying disk (default true)." }
                },
                "required": ["project_path", "source_path", "line_number", "new_line"],
                "additionalProperties": false
            }
        },
        {
            "name": "remove_project_memory_line",
            "description": "Safely delete an obsolete or hallucinated line from a writable project memory document with backup, Undo Ledger entry, and optional CAS guards. Defaults to dry_run=true.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": { "type": "string", "description": "Absolute path to the repository root." },
                    "source_path": { "type": "string", "description": "Absolute path to the writable memory Markdown/rule file." },
                    "line_number": { "type": "integer", "minimum": 1, "description": "1-based line number to delete." },
                    "expected_old_line": { "type": "string", "description": "Optional CAS guard: exact current line text expected before delete." },
                    "expected_file_sha256": { "type": "string", "description": "Optional CAS guard: expected file SHA-256 hex digest." },
                    "dry_run": { "type": "boolean", "description": "Preview deletion without modifying disk (default true)." }
                },
                "required": ["project_path", "source_path", "line_number"],
                "additionalProperties": false
            }
        },
        {
            "name": "batch_fix_project_memory",
            "description": "Preview or apply all high-confidence deterministic memory drift fixes (git renames, package manager fixes) in one atomic Undo transaction with per-line CAS guards. Defaults to dry_run=true.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": { "type": "string", "description": "Absolute path to the repository root." },
                    "dry_run": { "type": "boolean", "description": "Preview fixes without writing files (default true)." }
                },
                "required": ["project_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "resolve_memory_conflict",
            "description": "Arbitrate a cross-document memory contradiction by updating the losing document to match winner_fact_id (or custom_replacement) with CAS check and atomic Undo. Defaults to dry_run=true.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": { "type": "string", "description": "Absolute path to the repository root." },
                    "winner_fact_id": { "type": "string", "description": "Fact ID of the authoritative winning claim from verify_project_memory." },
                    "loser_fact_id": { "type": "string", "description": "Fact ID of the outdated/contradictory claim to update." },
                    "custom_replacement": { "type": "string", "description": "Optional custom single-line replacement text for the losing line." },
                    "dry_run": { "type": "boolean", "description": "Preview conflict resolution without modifying disk (default true)." }
                },
                "required": ["project_path", "winner_fact_id", "loser_fact_id"],
                "additionalProperties": false
            }
        },
        {
            "name": "promote_project_memory",
            "description": "Idempotently append a verified rule or constraint under `## 项目关键记忆` in a project memory doc (e.g. AGENTS.md) with automatic backup and Undo. Defaults to dry_run=true.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": { "type": "string", "description": "Absolute path to the repository root." },
                    "content_line": { "type": "string", "description": "Concise single-line memory rule to record." },
                    "target_rel_path": { "type": "string", "description": "Relative target memory doc path (default 'AGENTS.md')." },
                    "dry_run": { "type": "boolean", "description": "Preview without modifying disk (default true)." }
                },
                "required": ["project_path", "content_line"],
                "additionalProperties": false
            }
        },
        {
            "name": "curate_memory_candidates",
            "description": "Harvest pending project memory candidates from recent coding-agent sessions, or approve/dismiss/restore a candidate ID with atomic Undo and delete-resurrection protection.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": { "type": "string", "description": "Absolute path to the repository root." },
                    "action": { "type": "string", "enum": ["harvest", "approve", "dismiss", "restore"], "description": "Curation operation to run." },
                    "candidate_id": { "type": "string", "description": "Candidate ID (required for approve, dismiss, restore)." },
                    "content_line": { "type": "string", "description": "Optional edited rule text for approve (defaults to cached harvested line)." },
                    "target_rel_path": { "type": "string", "description": "Target relative doc path for approve (default 'AGENTS.md')." },
                    "also_sync_all": { "type": "boolean", "description": "Also sync canonical rules to sibling agent docs on approve (default true)." },
                    "dry_run": { "type": "boolean", "description": "Preview approve without modifying disk (default true)." }
                },
                "required": ["project_path", "action"],
                "additionalProperties": false
            }
        },
        {
            "name": "sync_project_rules",
            "description": "Preview or synchronize canonical project instructions (e.g. AGENTS.md) into managed blocks across CLAUDE.md, GEMINI.md, Cursor, Copilot, and Antigravity rule files with atomic Undo. Defaults to dry_run=true.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project_path": { "type": "string", "description": "Absolute path to the repository root." },
                    "canonical_rel_path": { "type": "string", "description": "Optional canonical source doc (defaults to AGENTS.md)." },
                    "target_ids": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional subset of target IDs (e.g. ['claude','cursor']). Empty syncs all targets."
                    },
                    "dry_run": { "type": "boolean", "description": "Preview sync plan without modifying disk (default true)." }
                },
                "required": ["project_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "manage_memory_state_and_undo",
            "description": "Pin/unpin/dismiss/restore verified memory facts, list project Undo Ledger entries, or execute a CAS-checked rollback of a previous memory correction.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["pin", "unpin", "dismiss_fact", "restore_fact", "list_undo", "undo"],
                        "description": "State or Undo action."
                    },
                    "project_path": { "type": "string", "description": "Repository path (required for list_undo)." },
                    "fact_id": { "type": "string", "description": "Fact ID (required for pin, unpin, dismiss_fact, restore_fact)." },
                    "undo_id": { "type": "string", "description": "Undo entry ID (required for undo)." },
                    "force": { "type": "boolean", "description": "For undo: force restore even if file changed externally (saves a pre-undo snapshot; default false)." }
                },
                "required": ["action"],
                "additionalProperties": false
            }
        }
    ])
}
