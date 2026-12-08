# Cage Architecture

Cage is a local, zero-telemetry **Multi-Agent Parallel Workbench** built in Rust + Tauri 2 + React 19.

## System Topology

```
┌─────────────────────────────────────────────────────────────────────────┐
│  Desktop UI (React 19 + Vite, Master-Detail Workbench + Menubar Tray)  │
│  ├─ Left Rail: Repo Groups · Parallel Worktrees · Live Status · ⚡      │
│  ├─ Main Pane: Changes & Diff · Sessions & Handoff · Checkpoints        │
│  └─ Drawers/Modals: Dispatch (⌘N) · Conflict Compare · Atomic Land      │
└───────────────────────────────┬─────────────────────────────────────────┘
                                │ Tauri 2 IPC (commands/{workbench,sessions,system}.rs)
┌───────────────────────────────┴─────────────────────────────────────────┐
│  Tauri Backend (cage-desktop) + Unix Approval Bridge (LOCAL_PEERCRED)   │
└───────────────────────────────┬─────────────────────────────────────────┘
                                │ direct crate link
┌───────────────────────────────┴─────────────────────────────────────────┐
│  cage-core (15 Pure Rust Modules — shared with cage-cli & 3-tab TUI)    │
│  ├─ worktrees/   : discover, radar, create, dispatch, diff, ops, land   │
│  ├─ sessions/    : agents, procs, parsers, scan, handoff                │
│  ├─ transcripts/ : search, replay, context, export                      │
│  ├─ checkpoint/  : refs/cage/checkpoints/* shadow snapshots & restore   │
│  ├─ sandbox/     : macOS Seatbelt profiles (workspace/strict/offline)   │
│  ├─ guard/       : DLP redaction, PreToolUse/PermissionRequest hooks    │
│  ├─ git_gate/    : staged/diff secret & forbidden-file gate             │
│  ├─ approval/    : 0600/0700 Unix socket + admin token protocol         │
│  └─ attention/, ports/, config/, system, sqlite, cache, updater         │
└─────────────────────────────────────────────────────────────────────────┘
```

## Core Design Principles

1. **One Workflow, End-to-End**: Every module directly serves parallel coding-agent execution (`dispatch` → `radar/compare` → `handoff` → `review/land` → `checkpoint/sandbox`).
2. **Non-Destructive by Default**:
   - Landing runs `git merge-tree --write-tree` conflict preflight and secret scanning before touching `main`, and automatically takes a `pre-land` shadow checkpoint on `main`.
   - Discarding worktree changes or restoring a checkpoint takes a safety shadow checkpoint first and preserves gitignored `.env*` files.
   - Shadow checkpoints live under `refs/cage/checkpoints/*` so `git log` and branch history stay completely clean.
3. **Zero Telemetry & Hardened Local Boundaries**:
   - All config, logs, and approval sockets enforce `0700` directory / `0600` file permissions and reject symlinks.
   - Approval IPC verifies peer UID via `LOCAL_PEERCRED` and separates hook request sockets from token-authenticated operator admin sockets.
   - Direct-first networking clears inherited proxy environment variables unless explicitly needed.
