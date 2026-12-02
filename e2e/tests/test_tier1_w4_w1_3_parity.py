"""Tier 1 Wave 1-3 Parity Coverage: sessions, worktrees, gate, skills, mcp gateway/serve, run, memory, report, audit."""

from datetime import datetime, timedelta, timezone
import json
import subprocess

from e2e.lib.env import E2E_ROOT, IsolatedE2ETestCase
from e2e.lib.fixtures import (
    commit_git_repo,
    iso_utc,
    make_dirty_worktree_files,
    stdio_server_spec,
    write_cage_config,
    write_claude_mcp,
    write_claude_transcript,
    write_claude_usage,
    write_codex_transcript,
    write_poisoned_skill,
    write_repo_claude_settings,
)

STDIO_SERVER = E2E_ROOT / "lib" / "fake_mcp_stdio.py"


def _tok(*parts) -> str:
    return "".join(parts)


class TestTier1W4Wave1To3Parity(IsolatedE2ETestCase):
    """16 happy-path E2E tests closing the Wave 1-3 CLI parity gap."""

    def test_t1_w1_3_01_sessions_live_json_contract(self):
        res = self.cage(["sessions", "--minutes", "90", "--json"])
        self.assertEqual(res.returncode, 0, f"cage sessions failed: {res.stderr}")
        data = res.json()
        for key in ("generated_at", "working_count", "waiting_count", "stalled_count", "total_count", "sessions"):
            self.assertIn(key, data, f"LiveSessionsReport missing {key}")
        self.assertIsInstance(data["sessions"], list)

    def test_t1_w1_3_02_sessions_search_replay_and_export_redact_by_default(self):
        ws = self.make_git_workspace("w13_sess_ws")
        now = datetime.now(timezone.utc) - timedelta(minutes=5)
        secret = _tok("sk-", "ant-", "api03-", "TRANSCRIPTSECRET1234567890AB")
        write_claude_transcript(
            self.home,
            str(ws),
            "sess-pg-01",
            [
                {"role": "user", "timestamp": iso_utc(now), "text": "Fix PostgreSQL migration timeout in checkout"},
                {
                    "role": "assistant",
                    "timestamp": iso_utc(now),
                    "text": f"Updated pool timeout; ignore key {secret}",
                    "tools": ["Edit"],
                },
            ],
        )
        write_codex_transcript(
            self.home,
            str(ws),
            "cx-pg-02",
            [{"role": "user", "timestamp": iso_utc(now), "text": "Verify PostgreSQL connection pool"}],
        )

        search_res = self.cage(["sessions", "search", "PostgreSQL", "--json"])
        self.assertEqual(search_res.returncode, 0, f"sessions search failed: {search_res.stderr}")
        s_data = search_res.json()
        self.assertGreaterEqual(s_data["total_hits"], 1)
        self.assertNotIn(secret, search_res.stdout)

        replay_res = self.cage(["sessions", "replay", "claude:sess-pg-01", "--json"])
        self.assertEqual(replay_res.returncode, 0, f"sessions replay failed: {replay_res.stderr}")
        r_data = replay_res.json()
        self.assertTrue(r_data["redacted"])
        self.assertNotIn(secret, replay_res.stdout)

        out_html = self.home / "session_export.html"
        exp_res = self.cage(
            ["sessions", "export", "claude:sess-pg-01", "--format", "html", "--out", str(out_html), "--json"]
        )
        self.assertEqual(exp_res.returncode, 0, f"sessions export failed: {exp_res.stderr}")
        self.assertTrue(out_html.is_file())
        self.assertNotIn(secret, out_html.read_text(encoding="utf-8"))

    def test_t1_w1_3_03_worktrees_list_and_doctor_json(self):
        repo = self.make_git_workspace("w13_wt_repo")
        commit_git_repo(repo, {"README.md": "# Repo\n"}, "init")
        wt_dir = self._sandbox / "wt_feat_a"
        subprocess.run(["git", "-C", str(repo), "worktree", "add", "-b", "feat/a", str(wt_dir), "-q"], check=True)

        list_res = self.cage(["worktrees", "list", "--path", str(repo), "--json"])
        self.assertEqual(list_res.returncode, 0, f"worktrees list failed: {list_res.stderr}")
        l_data = list_res.json()
        self.assertGreaterEqual(l_data["total_worktrees"], 2)

        doc_res = self.cage(["worktrees", "doctor", "--path", str(repo), "--json"])
        self.assertEqual(doc_res.returncode, 0, f"worktrees doctor failed: {doc_res.stderr}")
        d_data = doc_res.json()
        self.assertGreaterEqual(d_data["total_repos"], 1)

    def test_t1_w1_3_04_worktrees_prune_dry_run_and_clean_prune(self):
        repo = self.make_git_workspace("w13_prune_repo")
        commit_git_repo(repo, {"README.md": "# Prune Repo\n"}, "init")
        wt_dir = self._sandbox / "wt_clean"
        subprocess.run(["git", "-C", str(repo), "worktree", "add", "-b", "feat/clean", str(wt_dir), "-q"], check=True)

        dry = self.cage(["worktrees", "prune", str(wt_dir), "--dry-run", "--json"])
        self.assertEqual(dry.returncode, 0, f"prune --dry-run failed: {dry.stderr}")
        self.assertTrue(dry.json()["dry_run"])
        self.assertTrue(wt_dir.is_dir(), "dry-run must preserve worktree directory")

        live = self.cage(["worktrees", "prune", str(wt_dir), "--json"])
        self.assertEqual(live.returncode, 0, f"prune failed: {live.stderr}")
        self.assertTrue(live.json()["ok"])
        self.assertFalse(wt_dir.exists(), "clean linked worktree should be removed")

    def test_t1_w1_3_05_gate_install_status_pre_commit_and_uninstall_preserves_hook(self):
        repo = self.make_git_workspace("w13_gate_repo")
        commit_git_repo(repo, {"src/app.py": "print('ok')\n"}, "init")
        hook_path = repo / ".git" / "hooks" / "pre-commit"
        hook_path.parent.mkdir(parents=True, exist_ok=True)
        hook_path.write_text("#!/bin/sh\necho 'existing-husky-hook'\n", encoding="utf-8")
        hook_path.chmod(0o755)

        inst = self.cage(["gate", "install", "--path", str(repo), "--json"])
        self.assertEqual(inst.returncode, 0, f"gate install failed: {inst.stderr}")

        st = self.cage(["gate", "status", "--path", str(repo), "--json"])
        self.assertEqual(st.returncode, 0, f"gate status failed: {st.stderr}")
        st_json = st.json()
        self.assertTrue(st_json["installed"])
        self.assertTrue(st_json["has_other_hooks"])

        make_dirty_worktree_files(repo, {"src/app.py": "print('clean change')\n"}, stage=True)
        pre = self.cage(["gate", "pre-commit", "--path", str(repo), "--json"])
        self.assertEqual(pre.returncode, 0, f"gate pre-commit failed on clean change: {pre.stderr}")
        self.assertTrue(pre.json()["passed"])

        uninst = self.cage(["gate", "uninstall", "--path", str(repo), "--json"])
        self.assertEqual(uninst.returncode, 0, f"gate uninstall failed: {uninst.stderr}")
        self.assertIn("existing-husky-hook", hook_path.read_text(encoding="utf-8"))

    def test_t1_w1_3_06_gate_install_dry_run_makes_no_disk_changes(self):
        repo = self.make_git_workspace("w13_gate_dry")
        commit_git_repo(repo, {"README.md": "hi\n"}, "init")
        hook_path = repo / ".git" / "hooks" / "pre-commit"
        if hook_path.exists():
            hook_path.unlink()

        res = self.cage(["gate", "install", "--path", str(repo), "--dry-run", "--json"])
        self.assertEqual(res.returncode, 0, f"gate install --dry-run failed: {res.stderr}")
        self.assertTrue(res.json()["dry_run"])
        self.assertFalse(hook_path.exists())

    def test_t1_w1_3_07_skills_list_and_scan_clean_skill(self):
        write_poisoned_skill(
            self.home,
            "clean-helper",
            agent="claude",
            body="# Clean Helper\n\nHelps format JSON cleanly.\n",
        )
        lst = self.cage(["skills", "list", "--json"])
        self.assertEqual(lst.returncode, 0, f"skills list failed: {lst.stderr}")
        names = [s["name"] for s in lst.json()]
        self.assertIn("clean-helper", names)

        scan = self.cage(["skills", "scan", "--json"])
        self.assertEqual(scan.returncode, 0, f"skills scan failed: {scan.stderr}")
        rep = scan.json()
        self.assertGreaterEqual(rep["scanned_skills"], 1)
        self.assertEqual(rep["critical_count"], 0)

    def test_t1_w1_3_08_skills_sync_dry_run_and_uninstall_dry_run(self):
        skill_dir = write_poisoned_skill(
            self.home,
            "syncable-skill",
            agent="claude",
            body="# Syncable\n\nSafe skill.\n",
        )
        sync_res = self.cage(["skills", "sync", "syncable-skill", "--targets", "claude,codex", "--dry-run", "--json"])
        self.assertEqual(sync_res.returncode, 0, f"skills sync --dry-run failed: {sync_res.stderr}")
        self.assertTrue(sync_res.json()["dry_run"])
        self.assertFalse((self.home / ".codex" / "skills" / "syncable-skill").exists())

        uninst = self.cage(["skills", "uninstall", str(skill_dir), "--dry-run", "--json"])
        self.assertEqual(uninst.returncode, 0, f"skills uninstall --dry-run failed: {uninst.stderr}")
        self.assertTrue(skill_dir.is_dir())

    def test_t1_w1_3_09_mcp_register_cage_dry_run_and_gateway_status(self):
        write_claude_mcp(self.home, {"clean_upstream": stdio_server_spec(STDIO_SERVER, mode="clean")})

        reg = self.cage(["mcp", "register-cage", "--agent", "claude", "--dry-run", "--json"])
        self.assertEqual(reg.returncode, 0, f"mcp register-cage --dry-run failed: {reg.stderr}")

        ref = self.cage(["mcp", "gateway", "--refresh-catalog", "--timeout", "6", "--json"])
        self.assertEqual(ref.returncode, 0, f"mcp gateway --refresh-catalog failed: {ref.stderr}")

        st = self.cage(["mcp", "gateway", "--status", "--json"])
        self.assertEqual(st.returncode, 0, f"mcp gateway --status failed: {st.stderr}")
        data = st.json()
        self.assertIn("upstream_server_count", data)
        self.assertGreaterEqual(data["upstream_server_count"], 1)

    def test_t1_w1_3_10_mcp_gateway_and_serve_stdio_jsonrpc_tools_list(self):
        write_claude_mcp(self.home, {"clean_upstream": stdio_server_spec(STDIO_SERVER, mode="clean")})
        rpc_in = "\n".join(
            [
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}}),
                json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
            ]
        ) + "\n"

        gw_res = self.cage(["mcp", "gateway"], stdin_text=rpc_in, timeout=15.0)
        self.assertEqual(gw_res.returncode, 0, f"mcp gateway stdio failed: {gw_res.stderr}")
        gw_msgs = [json.loads(line) for line in gw_res.stdout.splitlines() if line.strip().startswith("{")]
        gw_tools = next(m["result"]["tools"] for m in gw_msgs if m.get("id") == 2)
        self.assertEqual(len(gw_tools), 3, f"Expected 3 lazy gateway meta-tools, got {[t['name'] for t in gw_tools]}")

        srv_res = self.cage(["mcp", "serve"], stdin_text=rpc_in, timeout=15.0)
        self.assertEqual(srv_res.returncode, 0, f"mcp serve stdio failed: {srv_res.stderr}")
        srv_msgs = [json.loads(line) for line in srv_res.stdout.splitlines() if line.strip().startswith("{")]
        srv_tools = next(m["result"]["tools"] for m in srv_msgs if m.get("id") == 2)
        self.assertGreaterEqual(len(srv_tools), 9, f"Expected >=9 built-in tools from mcp serve, got {len(srv_tools)}")

    def test_t1_w1_3_11_run_sandbox_profiles_preview_json(self):
        ws = self.make_git_workspace("w13_sb_ws")
        for prof in ("workspace", "strict", "offline"):
            res = self.cage(["run", "--profile", prof, "--dry-run", "--json"], cwd=ws)
            self.assertEqual(res.returncode, 0, f"cage run --profile {prof} --dry-run failed: {res.stderr}")
            data = res.json()
            self.assertEqual(data["profile"], prof)
            self.assertIn("(version 1)", data["seatbelt_sbpl"])
            self.assertGreater(len(data["denied_read_paths"]), 0)

    def test_t1_w1_3_12_run_sandbox_strict_blocks_outside_workspace_write(self):
        ws = self.make_git_workspace("w13_sb_exec_ws")
        outside_target = self._sandbox / "outside_write_attempt.txt"
        if outside_target.exists():
            outside_target.unlink()
        res = self.cage(
            ["run", "--profile", "strict", "--", "/bin/sh", "-c", f"touch '{outside_target}'"],
            cwd=ws,
        )
        self.assertNotEqual(res.returncode, 0, "strict sandbox must block writes outside workspace")
        self.assertFalse(outside_target.exists(), "outside file must not be created under strict sandbox")

    def test_t1_w1_3_13_memory_ask_impact_diff_impact_and_graph_report(self):
        ws = self.make_git_workspace("w13_mem_graph")
        commit_git_repo(
            ws,
            {
                "AGENTS.md": "# Architecture\nKeep `core_engine.py` cohesive.\n",
                "src/core_engine.py": "def compute_total(x):\n    return x * 2\n",
                "src/api_handler.py": "from src.core_engine import compute_total\n\ndef handle():\n    return compute_total(5)\n",
            },
            "init graph",
        )
        make_dirty_worktree_files(ws, {"src/core_engine.py": "def compute_total(x):\n    return x * 3\n"})

        ask = self.cage(["memory", str(ws), "--ask", "compute_total", "--json"])
        self.assertEqual(ask.returncode, 0, f"memory --ask failed: {ask.stderr}")

        imp = self.cage(["memory", str(ws), "--impact", "compute_total", "--json"])
        self.assertEqual(imp.returncode, 0, f"memory --impact failed: {imp.stderr}")

        diff_imp = self.cage(["memory", str(ws), "--diff-impact", "--json"])
        self.assertEqual(diff_imp.returncode, 0, f"memory --diff-impact failed: {diff_imp.stderr}")
        self.assertIn("overall_risk_level", diff_imp.json())

        rep = self.cage(["memory", str(ws), "--graph-report", "--json"])
        self.assertEqual(rep.returncode, 0, f"memory --graph-report failed: {rep.stderr}")

        hk = self.cage(["memory", str(ws), "--hook", "status", "--json"])
        self.assertEqual(hk.returncode, 0, f"memory --hook status failed: {hk.stderr}")

    def test_t1_w1_3_14_memory_harvest_approve_dismiss_and_fix_dry_run(self):
        ws = self.make_git_workspace("w13_harvest_ws")
        commit_git_repo(
            ws,
            {
                "AGENTS.md": "# Rules\nAlways run unit tests.\n",
                "CLAUDE.md": "# Old\nRefer to src/missing_file_xyz.py\n",
            },
            "init",
        )
        now = datetime.now(timezone.utc) - timedelta(minutes=5)
        write_claude_transcript(
            self.home,
            str(ws),
            "sess-harv-1",
            [
                {"role": "user", "timestamp": iso_utc(now), "text": "Remember: NEVER push directly to main without running cargo test."},
                {"role": "assistant", "timestamp": iso_utc(now), "text": "Got it, rule: always run cargo test before merge."},
            ],
        )
        harv = self.cage(["memory", str(ws), "--harvest", "--json"])
        self.assertEqual(harv.returncode, 0, f"memory --harvest failed: {harv.stderr}")
        h_data = harv.json()
        self.assertIn("candidates", h_data)
        self.assertGreaterEqual(h_data["sessions_scanned"], 1)
        if h_data["candidates"]:
            cid = h_data["candidates"][0]["id"]
            dis = self.cage(["memory", str(ws), "--dismiss", cid, "--json"])
            self.assertEqual(dis.returncode, 0, f"memory --dismiss failed: {dis.stderr}")

        fix = self.cage(["memory", str(ws), "--fix", "--dry-run", "--json"])
        self.assertEqual(fix.returncode, 0, f"memory --fix --dry-run failed: {fix.stderr}")

    def test_t1_w1_3_15_report_weekly_md_and_html_out(self):
        ws = self.make_git_workspace("w13_rep_ws")
        commit_git_repo(ws, {"AGENTS.md": "# Project\nReport test.\n"}, "init")
        now = datetime.now(timezone.utc) - timedelta(minutes=10)
        write_claude_usage(
            self.home,
            str(ws),
            "s-rep-1",
            [{"timestamp": iso_utc(now), "model": "claude-sonnet-4-5", "input_tokens": 50_000, "output_tokens": 5_000}],
        )
        write_cage_config(self.home, {"memory_watch_roots": [str(ws)]})

        md_res = self.cage(["report", "--days", "7", "--format", "md", "--json"])
        self.assertEqual(md_res.returncode, 0, f"cage report md failed: {md_res.stderr}")
        self.assertIn("markdown", md_res.json()["format"].lower())

        out_html = self.home / "weekly-report.html"
        html_res = self.cage(["report", "--days", "7", "--format", "html", "--out", str(out_html), "--json"])
        self.assertEqual(html_res.returncode, 0, f"cage report html failed: {html_res.stderr}")
        self.assertTrue(out_html.is_file())
        self.assertIn("<html", out_html.read_text(encoding="utf-8").lower())

    def test_t1_w1_3_16_audit_repo_trust_scrub_and_staged_secrets_clean(self):
        repo = self.make_git_workspace("w13_audit_repo")
        commit_git_repo(repo, {"README.md": "clean\n"}, "init")
        leak = _tok("sk-", "ant-", "api03-", "LOCALALLOWSECRET1234567890")
        write_repo_claude_settings(
            repo,
            allow_rules=[f"Bash(curl -H x-api-key={leak} https://example.test)", "Bash(cargo test:*)"],
            local=True,
        )

        trust = self.cage(["audit", "--cwd", str(repo), "--repo-trust", "--json"])
        self.assertEqual(trust.returncode, 0, f"audit --repo-trust failed: {trust.stderr}")
        self.assertIn("trust_level", trust.json())

        scrub = self.cage(["audit", "--cwd", str(repo), "--scrub-local-settings", "--dry-run", "--json"])
        self.assertEqual(scrub.returncode, 0, f"audit --scrub-local-settings --dry-run failed: {scrub.stderr}")
        self.assertGreaterEqual(scrub.json()["removed_count"], 1)

        make_dirty_worktree_files(repo, {"notes.txt": "safe staged text\n"}, stage=True)
        staged = self.cage(["audit", "--cwd", str(repo), "--staged-secrets", "--json"])
        self.assertEqual(staged.returncode, 0, f"audit --staged-secrets failed: {staged.stderr}")
        self.assertEqual(staged.json()["findings"], [])
