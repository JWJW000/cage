"""Fixture builders for isolated CageConfig, MCP configs, sensitive files, and offline billing logs."""

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sqlite3
import sys


def iso_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def epoch_ms(dt: datetime) -> int:
    return int(dt.astimezone(timezone.utc).timestamp() * 1000)


def write_cage_config(home: Path, cfg: dict, mode: int = 0o600) -> Path:
    cfg_dir = home / ".config" / "cage"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    path = cfg_dir / "config.json"
    path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
    os.chmod(path, mode)
    return path


def write_claude_mcp(home: Path, servers: dict, extra: dict = None) -> Path:
    path = home / ".claude.json"
    data = {"mcpServers": servers}
    if extra:
        data.update(extra)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return path


def write_cursor_mcp(home: Path, servers: dict) -> Path:
    d = home / ".cursor"
    d.mkdir(parents=True, exist_ok=True)
    path = d / "mcp.json"
    path.write_text(json.dumps({"mcpServers": servers}, indent=2) + "\n", encoding="utf-8")
    return path


def write_codex_mcp(home: Path, servers: dict) -> Path:
    d = home / ".codex"
    d.mkdir(parents=True, exist_ok=True)
    path = d / "config.toml"
    lines = []
    for name, spec in servers.items():
        lines.append(f"[mcp_servers.{name}]")
        if "command" in spec:
            lines.append(f'command = {json.dumps(spec["command"])}')
        if "args" in spec:
            lines.append(f'args = {json.dumps(spec["args"])}')
        if "url" in spec:
            lines.append(f'url = {json.dumps(spec["url"])}')
        if "enabled" in spec:
            val = "true" if spec["enabled"] else "false"
            lines.append(f"enabled = {val}")
        lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def write_project_mcp(workspace: Path, servers: dict) -> Path:
    path = workspace / ".mcp.json"
    path.write_text(json.dumps({"mcpServers": servers}, indent=2) + "\n", encoding="utf-8")
    return path


def stdio_server_spec(script_path: Path, mode: str = "clean", extra_args: list = None) -> dict:
    args = [str(script_path), "--mode", mode]
    if extra_args:
        args.extend(extra_args)
    return {"command": sys.executable, "args": args}


def create_sensitive_dotfile(home: Path, rel_path: str, content: str, mode: int = 0o644) -> Path:
    path = home / rel_path
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    os.chmod(path, mode)
    return path


def create_workspace_secret_file(
    workspace: Path,
    rel_path: str,
    content: str,
    *,
    gitignore_lines: list = None,
) -> Path:
    path = workspace / rel_path
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    if gitignore_lines is not None:
        gi = workspace / ".gitignore"
        gi.write_text("\n".join(gitignore_lines) + "\n", encoding="utf-8")
    return path


def write_claude_usage(
    home: Path,
    project_path: str,
    session_id: str,
    messages: list,
    slug: str = "e2e-proj",
) -> Path:
    proj_dir = home / ".claude" / "projects" / slug
    proj_dir.mkdir(parents=True, exist_ok=True)
    path = proj_dir / f"{session_id}.jsonl"
    lines = []
    for idx, m in enumerate(messages):
        rec = {
            "type": "assistant",
            "sessionId": session_id,
            "cwd": project_path,
            "timestamp": m["timestamp"],
            "message": {
                "id": m.get("id", f"msg_{session_id}_{idx}"),
                "role": "assistant",
                "model": m.get("model", "claude-sonnet-4-5"),
                "usage": {
                    "input_tokens": m.get("input_tokens", 0),
                    "cache_creation_input_tokens": m.get("cache_write_tokens", 0),
                    "cache_read_input_tokens": m.get("cache_read_tokens", 0),
                    "output_tokens": m.get("output_tokens", 0),
                },
            },
        }
        lines.append(json.dumps(rec))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def write_codex_usage(
    home: Path,
    cwd: str,
    session_id: str,
    turns: list,
    *,
    model: str = "gpt-5.4",
    rate_limits: dict = None,
) -> Path:
    sess_dir = home / ".codex" / "sessions" / "2026" / "12" / "01"
    sess_dir.mkdir(parents=True, exist_ok=True)
    path = sess_dir / f"rollout-{session_id}.jsonl"
    lines = [
        json.dumps(
            {
                "type": "turn_context",
                "timestamp": turns[0]["timestamp"] if turns else iso_utc(datetime.now(timezone.utc)),
                "payload": {"cwd": cwd, "model": model},
            }
        )
    ]
    cum_in = 0
    cum_cached = 0
    cum_out = 0
    for idx, t in enumerate(turns):
        # Codex cumulative total_token_usage includes cached inside input_tokens
        d_in = t.get("input_tokens", 0)
        d_cached = t.get("cache_read_tokens", 0)
        d_out = t.get("output_tokens", 0)
        cum_in += d_in + d_cached
        cum_cached += d_cached
        cum_out += d_out
        info = {
            "total_token_usage": {
                "input_tokens": cum_in,
                "cached_input_tokens": cum_cached,
                "output_tokens": cum_out,
            }
        }
        payload = {"type": "token_count", "info": info}
        if rate_limits is not None and idx == len(turns) - 1:
            payload["rate_limits"] = rate_limits
        lines.append(
            json.dumps(
                {
                    "type": "event_msg",
                    "timestamp": t["timestamp"],
                    "payload": payload,
                }
            )
        )
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def write_gemini_usage(home: Path, session_id: str, messages: list) -> Path:
    chats_dir = home / ".gemini" / "tmp" / "e2e-proj" / "chats"
    chats_dir.mkdir(parents=True, exist_ok=True)
    path = chats_dir / f"session-{session_id}.json"
    doc = {
        "sessionId": session_id,
        "projectHash": "e2e0001",
        "messages": [
            {
                "type": "gemini",
                "model": m.get("model", "gemini-2.5-pro"),
                "timestamp": m["timestamp"],
                "tokens": {
                    "input": m.get("input_tokens", 0),
                    "cached": m.get("cache_read_tokens", 0),
                    "output": m.get("output_tokens", 0),
                    "thoughts": m.get("thoughts_tokens", 0),
                },
            }
            for m in messages
        ],
    }
    path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return path


def write_alma_usage_db(home: Path, rows: list) -> Path:
    db_path = home / "Library" / "Application Support" / "alma" / "chat_threads.db"
    db_path.parent.mkdir(parents=True, exist_ok=True)
    if db_path.exists():
        db_path.unlink()
    conn = sqlite3.connect(str(db_path))
    cur = conn.cursor()
    cur.execute("CREATE TABLE workspaces (id TEXT PRIMARY KEY, path TEXT)")
    cur.execute(
        "CREATE TABLE chat_threads (id TEXT PRIMARY KEY, workspace_id TEXT, title TEXT)"
    )
    cur.execute(
        """
        CREATE TABLE usage_records (
            id TEXT PRIMARY KEY,
            thread_id TEXT,
            model TEXT,
            input_tokens INTEGER,
            output_tokens INTEGER,
            cached_input_tokens INTEGER,
            cache_write_input_tokens INTEGER,
            total_tokens INTEGER,
            timestamp TEXT
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE aux_usage_records (
            id TEXT PRIMARY KEY,
            thread_id TEXT,
            model TEXT,
            input_tokens INTEGER,
            output_tokens INTEGER,
            cached_input_tokens INTEGER,
            cache_write_input_tokens INTEGER,
            total_tokens INTEGER,
            timestamp TEXT
        )
        """
    )
    cur.execute("INSERT OR IGNORE INTO workspaces VALUES ('ws1', '/tmp/alma-proj')")
    cur.execute("INSERT OR IGNORE INTO chat_threads VALUES ('th1', 'ws1', 'E2E Thread')")
    for idx, r in enumerate(rows):
        in_tok = r.get("input_tokens", 0)
        out_tok = r.get("output_tokens", 0)
        cr_tok = r.get("cache_read_tokens", 0)
        cw_tok = r.get("cache_write_tokens", 0)
        tot = in_tok + out_tok + cr_tok + cw_tok
        cur.execute(
            "INSERT INTO usage_records VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                f"u_{idx}",
                r.get("thread_id", "th1"),
                r.get("model", "claude-sonnet-4-5"),
                in_tok,
                out_tok,
                cr_tok,
                cw_tok,
                tot,
                r["timestamp"],
            ),
        )
    conn.commit()
    conn.close()
    return db_path


def write_cursor_usage_db(home: Path, bubbles: list, workspace_uri: str = "file:///tmp/cursor-proj") -> Path:
    db_path = (
        home
        / "Library"
        / "Application Support"
        / "Cursor"
        / "User"
        / "globalStorage"
        / "state.vscdb"
    )
    db_path.parent.mkdir(parents=True, exist_ok=True)
    if db_path.exists():
        db_path.unlink()
    conn = sqlite3.connect(str(db_path))
    cur = conn.cursor()
    cur.execute("CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value BLOB)")
    cur.execute("CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value BLOB)")

    prompts = []
    generations = []
    composer_id = "comp-e2e-1"
    cur.execute(
        "INSERT INTO cursorDiskKV VALUES (?, ?)",
        (
            f"composerData:{composer_id}",
            json.dumps(
                {
                    "composerId": composer_id,
                    "workspaceUris": [workspace_uri],
                    "createdAt": bubbles[0]["ts_ms"] if bubbles else 1733011200000,
                }
            ),
        ),
    )

    for idx, b in enumerate(bubbles):
        bubble_id = f"bub-{idx}"
        payload = {
            "type": 2,
            "bubbleId": bubble_id,
            "composerId": composer_id,
            "modelName": b.get("model", "claude-sonnet-4-5"),
            "createdAt": b["ts_ms"],
            "tokenCount": {
                "inputTokens": b.get("input_tokens", 0),
                "outputTokens": b.get("output_tokens", 0),
                "cacheReadTokens": b.get("cache_read_tokens", 0),
                "cacheWriteTokens": b.get("cache_write_tokens", 0),
            },
        }
        cur.execute(
            "INSERT INTO cursorDiskKV VALUES (?, ?)",
            (f"bubbleId:{composer_id}:{bubble_id}", json.dumps(payload)),
        )
        prompts.append({"text": f"prompt {idx}", "commandType": 4})
        generations.append(
            {
                "unixMs": b["ts_ms"],
                "generationUUID": f"gen-{idx}",
                "type": "composer",
                "textDescription": f"gen {idx}",
            }
        )

    cur.execute("INSERT INTO ItemTable VALUES ('aiService.prompts', ?)", (json.dumps(prompts),))
    cur.execute("INSERT INTO ItemTable VALUES ('aiService.generations', ?)", (json.dumps(generations),))
    conn.commit()
    conn.close()
    return db_path


def write_antigravity_usage(home: Path, conversations: list) -> Path:
    ag_dir = home / ".gemini" / "antigravity"
    ag_dir.mkdir(parents=True, exist_ok=True)
    db_path = ag_dir / "conversation_summaries.db"
    if db_path.exists():
        db_path.unlink()
    conn = sqlite3.connect(str(db_path))
    cur = conn.cursor()
    cur.execute(
        """
        CREATE TABLE conversation_summaries (
            conversation_id text PRIMARY KEY,
            title text,
            preview text,
            step_count integer,
            last_modified_time datetime,
            workspace_uris text,
            status text,
            source text,
            project_id text,
            agent_name text,
            parent_conversation_id text,
            nesting_depth integer,
            battle_id text,
            winning_conversation_id text,
            not_fully_idle numeric,
            killed numeric,
            last_user_input_time datetime,
            last_user_input_step_index integer,
            app_data_dir text,
            raw_summary blob,
            group_id text
        )
        """
    )
    for idx, c in enumerate(conversations):
        cid = c.get("conversation_id", f"ag-conv-{idx}")
        cur.execute(
            """
            INSERT INTO conversation_summaries (
                conversation_id, title, preview, step_count, last_modified_time,
                workspace_uris, status, source, project_id, agent_name
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                cid,
                c.get("title", f"Conversation {idx}"),
                c.get("preview", "E2E conversation"),
                c.get("step_count", 4),
                c["timestamp"],
                json.dumps([c.get("workspace_uri", "file:///tmp/ag-proj")]),
                "COMPLETED",
                "antigravity",
                c.get("project_id", "ag-proj"),
                c.get("model", "gemini-2.5-pro"),
            ),
        )
        # Also write brain usage metadata if model/tokens provided
        brain_dir = ag_dir / "brain" / cid
        brain_dir.mkdir(parents=True, exist_ok=True)
        (brain_dir / "usage.json").write_text(
            json.dumps(
                {
                    "conversation_id": cid,
                    "model": c.get("model", "gemini-2.5-pro"),
                    "timestamp": c["timestamp"],
                    "input_tokens": c.get("input_tokens", 10000),
                    "output_tokens": c.get("output_tokens", 2000),
                    "cache_read_tokens": c.get("cache_read_tokens", 0),
                    "cache_write_tokens": c.get("cache_write_tokens", 0),
                }
            )
            + "\n",
            encoding="utf-8",
        )
    conn.commit()
    conn.close()
    return db_path


def write_cline_usage(
    home: Path,
    task_id: str,
    api_requests: list,
    *,
    host: str = "Code",
    extension_id: str = "saoudrizwan.claude-dev",
) -> Path:
    task_dir = (
        home
        / "Library"
        / "Application Support"
        / host
        / "User"
        / "globalStorage"
        / extension_id
        / "tasks"
        / task_id
    )
    task_dir.mkdir(parents=True, exist_ok=True)
    ui_path = task_dir / "ui_messages.json"
    entries = []
    for idx, req in enumerate(api_requests):
        payload = {
            "request": f"step {idx}",
            "tokensIn": req.get("input_tokens", 0),
            "tokensOut": req.get("output_tokens", 0),
            "cacheWrites": req.get("cache_write_tokens", 0),
            "cacheReads": req.get("cache_read_tokens", 0),
            "cost": req.get("cost_usd", 0.0),
            "apiProtocol": req.get("protocol", "anthropic"),
            "model": req.get("model", "claude-sonnet-4-5"),
        }
        entries.append(
            {
                "ts": req["ts_ms"],
                "type": "say",
                "say": "api_req_started",
                "text": json.dumps(payload),
            }
        )
    ui_path.write_text(json.dumps(entries, indent=2) + "\n", encoding="utf-8")
    return ui_path


def write_roo_usage(home: Path, task_id: str, api_requests: list, *, host: str = "Code") -> Path:
    return write_cline_usage(
        home,
        task_id,
        api_requests,
        host=host,
        extension_id="rooveterinaryinc.roo-cline",
    )


def write_aider_history(base_dir: Path, entries: list) -> Path:
    base_dir.mkdir(parents=True, exist_ok=True)
    path = base_dir / ".aider.chat.history.md"
    blocks = []
    for e in entries:
        ts_str = e["started_at"]  # e.g. "2026-12-01 10:00:00"
        model = e.get("model", "claude-sonnet-4-5")
        sent = e.get("sent_str", "10k")
        recv = e.get("recv_str", "2k")
        msg_cost = e.get("msg_cost", 0.06)
        sess_cost = e.get("sess_cost", msg_cost)
        blocks.append(
            f"# aider chat started at {ts_str}\n\n"
            f"#### /model {model}\n\n"
            f"> Tokens: {sent} sent, {recv} received. Cost: ${msg_cost:.4f} message, ${sess_cost:.4f} session.\n"
        )
    path.write_text("\n".join(blocks), encoding="utf-8")
    return path


def write_magpie_usage(home: Path, rows: list) -> Path:
    mag_dir = home / ".config" / "magpie"
    mag_dir.mkdir(parents=True, exist_ok=True)
    path = mag_dir / "usage.jsonl"
    lines = [
        json.dumps(
            {
                "t": r["timestamp"],
                "agent": r["agent"],
                "served": r.get("model", "claude-sonnet-4-5"),
                "in": r.get("input_tokens", 0),
                "out": r.get("output_tokens", 0),
                "cache_read": r.get("cache_read_tokens", 0),
                "cache_write": r.get("cache_write_tokens", 0),
            }
        )
        for r in rows
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


# ---------------------------------------------------------------------------
# Wave 4 & Wave 1-3 Fixture Helpers
# ---------------------------------------------------------------------------


def commit_git_repo(repo: Path, files: dict = None, message: str = "chore: init") -> str:
    """Write initial files (if any) and create a Git commit, returning the commit SHA."""
    import subprocess

    if files:
        for rel, content in files.items():
            target = repo / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(content, bytes):
                target.write_bytes(content)
            else:
                target.write_text(content, encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", message], check=True)
    return subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()


def make_dirty_worktree_files(worktree_path: Path, files: dict, *, stage: bool = False) -> list:
    """Create or modify files inside a Git worktree, optionally staging them."""
    import subprocess

    written = []
    for rel, content in files.items():
        target = worktree_path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            target.write_bytes(content)
        else:
            target.write_text(content, encoding="utf-8")
        written.append(target)
    if stage and written:
        subprocess.run(["git", "-C", str(worktree_path), "add", "-A"], check=True)
    return written


def write_claude_transcript(
    home: Path,
    project_path: str,
    session_id: str,
    turns: list,
    slug: str = None,
) -> Path:
    """Write a Claude Code JSONL transcript supporting user/assistant/tool_use/error turns."""
    if slug is None:
        encoded = re.sub(r"[/. _]", "-", project_path)
        if len(encoded) > 200 or not encoded:
            base = Path(project_path).name
            encoded = re.sub(r"[._ ]", "-", base) or "e2e-proj"
        slug = encoded
    proj_dir = home / ".claude" / "projects" / slug
    proj_dir.mkdir(parents=True, exist_ok=True)
    path = proj_dir / f"{session_id}.jsonl"
    lines = []
    for idx, t in enumerate(turns):
        role = t.get("role", "user" if idx % 2 == 0 else "assistant")
        ts = t.get("timestamp", iso_utc(datetime.now(timezone.utc)))
        content_blocks = []
        if "text" in t and t["text"] is not None:
            content_blocks.append({"type": "text", "text": t["text"]})
        for tool in t.get("tools", []):
            content_blocks.append({"type": "tool_use", "name": tool, "input": t.get("tool_input", {})})
        if "tool_result" in t and t["tool_result"] is not None:
            content_blocks.append({"type": "tool_result", "content": t["tool_result"]})
        msg = {
            "id": t.get("id", f"msg_{session_id}_{idx}"),
            "role": role,
            "content": content_blocks if content_blocks else t.get("raw_content", ""),
        }
        if role == "assistant":
            msg["model"] = t.get("model", "claude-sonnet-4-5")
            msg["usage"] = {
                "input_tokens": t.get("input_tokens", 1200),
                "cache_creation_input_tokens": t.get("cache_write_tokens", 0),
                "cache_read_input_tokens": t.get("cache_read_tokens", 300),
                "output_tokens": t.get("output_tokens", 180),
            }
        rec = {
            "type": role,
            "sessionId": session_id,
            "cwd": project_path,
            "timestamp": ts,
            "message": msg,
        }
        lines.append(json.dumps(rec))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def write_codex_transcript(
    home: Path,
    cwd: str,
    session_id: str,
    turns: list,
    *,
    model: str = "gpt-5.4",
) -> Path:
    """Write a Codex CLI JSONL transcript under ~/.codex/sessions/."""
    sess_dir = home / ".codex" / "sessions" / "2026" / "12" / "01"
    sess_dir.mkdir(parents=True, exist_ok=True)
    path = sess_dir / f"rollout-{session_id}.jsonl"
    ts0 = (
        turns[0].get("timestamp", iso_utc(datetime.now(timezone.utc)))
        if turns
        else iso_utc(datetime.now(timezone.utc))
    )
    lines = [
        json.dumps(
            {
                "type": "session_meta",
                "timestamp": ts0,
                "payload": {"id": session_id, "cwd": cwd, "model": model},
            }
        ),
        json.dumps(
            {
                "type": "turn_context",
                "timestamp": ts0,
                "payload": {"cwd": cwd, "model": model},
            }
        ),
    ]
    for t in turns:
        role = t.get("role", "user")
        ts = t.get("timestamp", ts0)
        item_type = "input_text" if role == "user" else "output_text"
        lines.append(
            json.dumps(
                {
                    "type": "response_item",
                    "timestamp": ts,
                    "payload": {
                        "type": "message",
                        "role": role,
                        "content": [{"type": item_type, "text": t.get("text", "")}],
                    },
                }
            )
        )
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def write_gemini_transcript(
    home: Path,
    cwd: str,
    session_id: str,
    turns: list,
    *,
    model: str = "gemini-2.5-pro",
) -> Path:
    """Write a Gemini CLI JSON transcript under ~/.gemini/tmp/<proj>/chats/."""
    chats_dir = home / ".gemini" / "tmp" / "e2e-proj" / "chats"
    chats_dir.mkdir(parents=True, exist_ok=True)
    path = chats_dir / f"session-{session_id}.json"
    ts0 = iso_utc(datetime.now(timezone.utc))
    messages = []
    for t in turns:
        role = t.get("role", "user")
        msg_type = "user" if role == "user" else "gemini"
        messages.append(
            {
                "type": msg_type,
                "role": role,
                "model": t.get("model", model),
                "timestamp": t.get("timestamp", ts0),
                "content": t.get("text", ""),
            }
        )
    doc = {
        "sessionId": session_id,
        "cwd": cwd,
        "projectHash": "e2e0001",
        "messages": messages,
    }
    path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return path


def write_opencode_transcript(
    home: Path,
    project_path: str,
    session_id: str,
    turns: list,
) -> Path:
    """Write an OpenCode SQLite session + messages into ~/.local/share/opencode/opencode.db."""
    db_path = home / ".local" / "share" / "opencode" / "opencode.db"
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    cur = conn.cursor()
    cur.execute(
        "CREATE TABLE IF NOT EXISTS session (id TEXT PRIMARY KEY, directory TEXT)"
    )
    cur.execute(
        "CREATE TABLE IF NOT EXISTS message (id TEXT PRIMARY KEY, session_id TEXT, time_created INTEGER, data TEXT)"
    )
    cur.execute(
        "INSERT OR REPLACE INTO session (id, directory) VALUES (?, ?)",
        (session_id, project_path),
    )
    base_ms = 1733011200000
    for idx, t in enumerate(turns):
        role = t.get("role", "user" if idx % 2 == 0 else "assistant")
        payload = {"role": role, "text": t.get("text", "")}
        cur.execute(
            "INSERT OR REPLACE INTO message (id, session_id, time_created, data) VALUES (?, ?, ?, ?)",
            (f"{session_id}-m{idx}", session_id, base_ms + idx * 1000, json.dumps(payload)),
        )
    conn.commit()
    conn.close()
    return db_path


def write_poisoned_skill(
    home: Path,
    skill_name: str,
    *,
    agent: str = "claude",
    body: str = None,
    script_name: str = None,
    script_body: str = None,
) -> Path:
    """Create a skill directory under the specified agent's global skills folder."""
    root_map = {
        "agents": home / ".agents" / "skills",
        "claude": home / ".claude" / "skills",
        "codex": home / ".codex" / "skills",
        "cursor": home / ".cursor" / "skills",
        "antigravity": home / ".gemini" / "config" / "skills",
        "opencode": home / ".config" / "opencode" / "skills",
    }
    base = root_map.get(agent, home / ".claude" / "skills")
    skill_dir = base / skill_name
    skill_dir.mkdir(parents=True, exist_ok=True)
    md_text = body if body is not None else f"# {skill_name}\n\nStandard helper skill.\n"
    (skill_dir / "SKILL.md").write_text(md_text, encoding="utf-8")
    if script_name and script_body is not None:
        sp = skill_dir / script_name
        sp.parent.mkdir(parents=True, exist_ok=True)
        sp.write_text(script_body, encoding="utf-8")
    return skill_dir


def write_repo_claude_settings(
    repo: Path,
    *,
    hooks: dict = None,
    allow_rules: list = None,
    local: bool = False,
) -> Path:
    """Write .claude/settings.json or .claude/settings.local.json inside a repo."""
    claude_dir = repo / ".claude"
    claude_dir.mkdir(parents=True, exist_ok=True)
    fname = "settings.local.json" if local else "settings.json"
    path = claude_dir / fname
    doc = {}
    if hooks is not None:
        doc["hooks"] = hooks
    if allow_rules is not None:
        doc["permissions"] = {"allow": allow_rules}
    path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return path


class ApprovalSocketServer:
    """Thread-backed Unix domain socket server implementing Cage W4-F5 approval protocol.

    Enforces 0700 parent directory and 0600 socket permissions, line-delimited JSON:
    - Incoming `{"op": "request", "payload": PendingApprovalRequest}`
    - Incoming `{"op": "resolve", "request_id": "...", "decision": "allow"|"deny", "reason": ...}`
    """

    def __init__(
        self,
        sock_path: Path,
        *,
        auto_decision: str = None,
        auto_reason: str = None,
        silent: bool = False,
    ):
        self.sock_path = Path(sock_path)
        self.auto_decision = auto_decision
        self.auto_reason = auto_reason
        self.silent = silent
        self.requests = []
        self.resolved_ids = set()
        self.rejected_resolutions = []
        self._pending = {}
        self._lock = None
        self._req_event = None
        self._stop = None
        self._server_sock = None
        self._thread = None
        self._open_conns = []

    def __enter__(self):
        import socket
        import threading

        sock_str = str(self.sock_path)
        if len(os.fsencode(sock_str)) > 103:
            raise ValueError(f"Socket path exceeds macOS 103-byte sun_path limit: {sock_str}")

        self.sock_path.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(self.sock_path.parent, 0o700)
        if self.sock_path.exists() or self.sock_path.is_symlink():
            self.sock_path.unlink()

        self._lock = threading.Lock()
        self._req_event = threading.Event()
        self._stop = threading.Event()

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(sock_str)
        os.chmod(self.sock_path, 0o600)
        srv.listen(16)
        srv.settimeout(0.1)
        self._server_sock = srv

        self._thread = threading.Thread(target=self._serve_loop, daemon=True)
        self._thread.start()
        return self

    def _serve_loop(self):
        import socket
        import threading

        while not self._stop.is_set():
            try:
                conn, _ = self._server_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with self._lock:
                self._open_conns.append(conn)
            t = threading.Thread(target=self._handle_conn, args=(conn,), daemon=True)
            t.start()

    def _handle_conn(self, conn):
        try:
            conn.settimeout(0.2)
            buf = b""
            while not self._stop.is_set():
                try:
                    chunk = conn.recv(4096)
                except OSError:
                    break
                if not chunk:
                    break
                buf += chunk
                if b"\n" in buf:
                    break
            line = buf.decode("utf-8", errors="replace").splitlines()[0].strip() if buf else ""
            if not line:
                conn.close()
                return
            msg = json.loads(line)
            op = msg.get("op")
            if op == "request":
                payload = msg.get("payload", {})
                rid = payload.get("request_id", "")
                with self._lock:
                    self.requests.append(payload)
                    if not self.silent and self.auto_decision is None:
                        self._pending[rid] = conn
                    self._req_event.set()
                if self.silent:
                    return
                if self.auto_decision is not None:
                    resp = {
                        "request_id": rid,
                        "decision": self.auto_decision,
                        "reason": self.auto_reason,
                    }
                    conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
                    conn.close()
            elif op == "resolve":
                rid = msg.get("request_id", "")
                dec = msg.get("decision", "deny")
                reason = msg.get("reason")
                target_conn = None
                with self._lock:
                    if rid and rid in self._pending and rid not in self.resolved_ids:
                        target_conn = self._pending.pop(rid)
                        self.resolved_ids.add(rid)
                    else:
                        self.rejected_resolutions.append(msg)
                if target_conn is not None:
                    resp = {"request_id": rid, "decision": dec, "reason": reason}
                    try:
                        target_conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
                    finally:
                        try:
                            target_conn.close()
                        except OSError:
                            pass
                    ack = {"ok": True, "resolved": True, "request_id": rid, "decision": dec}
                else:
                    ack = {"ok": False, "resolved": False, "request_id": rid}
                conn.sendall((json.dumps(ack) + "\n").encode("utf-8"))
                conn.close()
            else:
                conn.close()
        except Exception:
            try:
                conn.close()
            except OSError:
                pass

    def wait_for_request(self, timeout: float = 5.0) -> dict:
        if not self._req_event.wait(timeout=timeout):
            raise TimeoutError(f"No approval request received on {self.sock_path} within {timeout}s")
        with self._lock:
            return dict(self.requests[-1])

    def __exit__(self, exc_type, exc, tb):
        if self._stop:
            self._stop.set()
        if self._server_sock:
            try:
                self._server_sock.close()
            except OSError:
                pass
        if self._lock:
            with self._lock:
                for c in list(self._pending.values()) + list(self._open_conns):
                    try:
                        c.close()
                    except OSError:
                        pass
                self._pending.clear()
                self._open_conns.clear()
        if self._thread:
            self._thread.join(timeout=1.0)
        if self.sock_path.exists() or self.sock_path.is_symlink():
            try:
                self.sock_path.unlink()
            except OSError:
                pass
