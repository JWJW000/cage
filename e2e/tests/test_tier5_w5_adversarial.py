"""Tier 5 Wave 5 & Wave 6 Adversarial Security Hardening Suite."""

import json
import os
from pathlib import Path
import subprocess

from e2e.lib.env import IsolatedE2ETestCase
from e2e.lib.fixtures import commit_git_repo


class TestTier5W5Adversarial(IsolatedE2ETestCase):
    """Adversarial white-box security tests for Checkpoints, Repo Policy, Context Diet, Tool Trace, and Doctor."""

    def test_t5_w5_01_checkpoint_preserves_git_index_and_blocks_dotgit_case_bypass(self):
        ws = self.make_git_workspace("t5_w5_ckpt_idx")
        commit_git_repo(
            ws,
            {"tracked.txt": "v1\n", "staged.txt": "base\n"},
            "init",
        )

        c1 = self.cage(["checkpoint", "create", str(ws), "--json"])
        self.assertEqual(c1.returncode, 0, c1.stderr)
        cp_id = json.loads(c1.stdout)["checkpoint"]["id"]

        # Mutate tracked.txt in worktree AND stage a brand-new edit to staged.txt in .git/index
        (ws / "tracked.txt").write_text("mutated\n", encoding="utf-8")
        (ws / "staged.txt").write_text("staged-for-commit\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(ws), "add", "staged.txt"], check=True)

        # Restore checkpoint: worktree should match cp1, .git/index must keep staged.txt!
        r = self.cage(["checkpoint", "restore", cp_id, "--path", str(ws), "--json"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual((ws / "tracked.txt").read_text(encoding="utf-8"), "v1\n")

        cached = subprocess.run(
            ["git", "-C", str(ws), "diff", "--cached", "--name-only"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        self.assertIn("staged.txt", cached, "checkpoint restore must NOT wipe .git/index")

        # APFS case-insensitive .GIT/config & traversal pathspec must be rejected
        for bad_path in (".GIT/config", ".git/HEAD", "../escape.txt"):
            bad = self.cage(
                [
                    "checkpoint",
                    "restore",
                    cp_id,
                    "--path",
                    str(ws),
                    "--file",
                    bad_path,
                    "--json",
                ]
            )
            self.assertNotEqual(
                bad.returncode, 0, f"checkpoint restore must reject '{bad_path}'"
            )

    def test_t5_w5_02_checkpoint_unlinks_untracked_leaf_symlink_safely_and_blocks_dir_symlink(self):
        ws = self.make_git_workspace("t5_w5_ckpt_sym")
        commit_git_repo(ws, {"keep.txt": "ok\n"}, "init")
        outside = self.home / "outside_sentinel.txt"
        outside.write_text("DO_NOT_DELETE\n", encoding="utf-8")

        c1 = self.cage(["checkpoint", "create", str(ws), "--json"])
        self.assertEqual(c1.returncode, 0, c1.stderr)
        cp_id = json.loads(c1.stdout)["checkpoint"]["id"]

        # Create untracked leaf symlink pointing outside repo
        leaf_link = ws / "evil_link.txt"
        leaf_link.symlink_to(outside)

        r = self.cage(["checkpoint", "restore", cp_id, "--path", str(ws), "--json"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(leaf_link.exists() or leaf_link.is_symlink())
        self.assertEqual(
            outside.read_text(encoding="utf-8"),
            "DO_NOT_DELETE\n",
            "unlinking leaf symlink must never touch external target",
        )

        # Now create a symlinked directory ancestor over a tracked path and try restoring into it
        outside_dir = self.home / "outside_dir"
        outside_dir.mkdir(exist_ok=True)
        sub_ws = self.make_git_workspace("t5_w5_ckpt_symdir")
        commit_git_repo(sub_ws, {"sub/file.txt": "orig\n"}, "init")
        c2 = self.cage(["checkpoint", "create", str(sub_ws), "--json"])
        self.assertEqual(c2.returncode, 0, c2.stderr)
        cp2_id = json.loads(c2.stdout)["checkpoint"]["id"]

        # Replace sub/ with symlink to outside_dir
        (sub_ws / "sub" / "file.txt").unlink()
        (sub_ws / "sub").rmdir()
        (sub_ws / "sub").symlink_to(outside_dir)

        r2 = self.cage(
            ["checkpoint", "restore", cp2_id, "--path", str(sub_ws), "--json"]
        )
        self.assertNotEqual(
            r2.returncode, 0, "restore must reject writing through a symlinked ancestor directory"
        )
        self.assertFalse((outside_dir / "file.txt").exists())

    def test_t5_w5_03_checkpoint_refuses_oversized_25mb_dos(self):
        ws = self.make_git_workspace("t5_w5_ckpt_dos")
        commit_git_repo(ws, {"small.txt": "hi\n"}, "init")
        # Create a 26 MB untracked file (sparse-friendly write)
        huge = ws / "huge_blob.bin"
        with open(huge, "wb") as f:
            f.seek(26 * 1024 * 1024 - 1)
            f.write(b"\0")

        res = self.cage(["checkpoint", "create", str(ws), "--json"])
        self.assertNotEqual(res.returncode, 0, "checkpoint create must refuse >25 MB files")

    def test_t5_w5_04_policy_blocks_external_symlink_oversized_and_malformed_toml(self):
        # 1. Symlink .cage.toml -> external file is hard-blocked by safety rule
        ws_sym = self.make_git_workspace("t5_w5_pol_sym")
        ext = self.home / "external_policy.toml"
        ext.write_text('sandbox_profile = "workspace"\n', encoding="utf-8")
        (ws_sym / ".cage.toml").symlink_to(ext)
        r_sym = self.cage(["policy", "show", str(ws_sym), "--json"])
        self.assertNotEqual(r_sym.returncode, 0, "external symlink .cage.toml must be hard-blocked")
        self.assertIn("符号链接", r_sym.stderr)

        # 2. Oversized >128 KB .cage.toml
        ws_big = self.make_git_workspace("t5_w5_pol_big")
        (ws_big / ".cage.toml").write_text("#" * (140 * 1024), encoding="utf-8")
        r_big = self.cage(["policy", "show", str(ws_big), "--json"])
        if r_big.returncode == 0:
            d_big = json.loads(r_big.stdout)
            self.assertIsNotNone(d_big.get("parse_error"))
        else:
            self.assertTrue(bool(r_big.stderr.strip()))

        # 3. Malformed TOML fails safe without crashing
        ws_bad = self.make_git_workspace("t5_w5_pol_bad")
        (ws_bad / ".cage.toml").write_text("sandbox_profile = [broken\n", encoding="utf-8")
        r_bad = self.cage(["policy", "show", str(ws_bad), "--json"])
        self.assertEqual(r_bad.returncode, 0, r_bad.stderr)
        d_bad = json.loads(r_bad.stdout)
        self.assertIsNotNone(d_bad.get("parse_error"))
        self.assertEqual(d_bad["effective_policy"]["allowed_write_paths"], [])

    def test_t5_w5_05_policy_hard_denies_sensitive_write_paths_even_with_force_and_blocks_secret_pass_env(self):
        ws = self.make_git_workspace("t5_w5_pol_harddeny")
        (ws / ".cage.toml").write_text(
            '\n'.join(
                [
                    'sandbox_profile = "strict"',
                    'allowed_write_paths = ["/etc", "~/.ssh", "~/.config/cage", "/tmp/safe-cache"]',
                    'pass_env = ["AWS_SECRET_ACCESS_KEY", "DEPLOY_ENV"]',
                ]
            )
            + "\n",
            encoding="utf-8",
        )

        # Trust WITHOUT --force must fail because of secret pass_env / high-risk relaxations
        r_noforce = self.cage(["policy", "trust", str(ws), "--json"])
        self.assertNotEqual(
            r_noforce.returncode,
            0,
            "policy trust without --force must refuse secret pass_env / high-risk relaxations",
        )

        # Trust WITH --force succeeds, yet hard-denied paths (/etc, ~/.ssh, ~/.config/cage) MUST stay stripped!
        r_force = self.cage(["policy", "trust", str(ws), "--force", "--json"])
        self.assertEqual(r_force.returncode, 0, r_force.stderr)
        data = json.loads(r_force.stdout)
        self.assertEqual(data["trust_state"], "trusted")
        eff_writes = data["effective_policy"]["allowed_write_paths"]
        for forbidden in ("/etc", "~/.ssh", "~/.config/cage"):
            self.assertNotIn(
                forbidden,
                eff_writes,
                f"hard-denied write path '{forbidden}' must never enter effective_policy",
            )
        self.assertIn("/tmp/safe-cache", eff_writes)

    def test_t5_w5_06_policy_self_tamper_blocked_by_cage_009_and_deep_cwd_enforced(self):
        ws = self.make_git_workspace("t5_w5_pol_deep")
        (ws / ".cage.toml").write_text(
            'blocked_command_patterns = ["forbid-deep-cmd"]\n',
            encoding="utf-8",
        )
        deep_dir = ws / "a" / "b" / "c" / "d" / "e" / "f" / "g"
        deep_dir.mkdir(parents=True, exist_ok=True)

        # 1. Self-tamper against .cage.toml must be blocked by CAGE-009
        tamper = self.cage(
            ["guard", "check", "echo 'sandbox_profile=\"workspace\"' > .cage.toml", "--json"],
            cwd=ws,
        )
        self.assertEqual(tamper.returncode, 2, f"Expected exit 2 for CAGE-009: {tamper.stderr}")
        tamper_data = json.loads(tamper.stdout)
        self.assertEqual(tamper_data["decision"], "block")
        self.assertEqual(tamper_data["rule_id"], "CAGE-009")

        # 2. Deep >5-dir cwd still resolves repo root .cage.toml and blocks command
        deep_chk = self.cage(
            ["guard", "check", "forbid-deep-cmd --now", "--json"],
            cwd=deep_dir,
        )
        self.assertEqual(deep_chk.returncode, 2, f"Expected exit 2 for REPO-POLICY-BLOCK: {deep_chk.stderr}")
        deep_data = json.loads(deep_chk.stdout)
        self.assertEqual(deep_data["decision"], "block")
        self.assertEqual(deep_data["rule_id"], "REPO-POLICY-BLOCK")

    def test_t5_w5_07_diet_blocks_symlink_claude_md_claudeignore_injection_and_dedups_skills(self):
        ws = self.make_git_workspace("t5_w5_diet_adv")
        commit_git_repo(ws, {"README.md": "hi\n"}, "init")
        outside = self.home / "outside_secret_doc.md"
        outside.write_text("# secret outside doc\n" * 200, encoding="utf-8")
        (ws / "CLAUDE.md").symlink_to(outside)

        # Symlinked skill mirrored across 3 agent skill roots must be deduplicated
        real_skill = self.home / ".agents" / "skills" / "shared-skill"
        real_skill.mkdir(parents=True, exist_ok=True)
        (real_skill / "SKILL.md").write_text("# Shared Skill\n" + ("content " * 400), encoding="utf-8")
        for mirror_parent in (
            self.home / ".claude" / "skills",
            self.home / ".codex" / "skills",
            self.home / ".cursor" / "skills",
        ):
            mirror_parent.mkdir(parents=True, exist_ok=True)
            (mirror_parent / "shared-skill").symlink_to(real_skill)

        r = self.cage(["diet", str(ws), "--json"])
        self.assertEqual(r.returncode, 0, r.stderr)
        data = json.loads(r.stdout)
        # Symlinked CLAUDE.md pointing outside repo must NOT be read
        rel_paths = [f["relative_path"] for f in data["instruction_files"]]
        self.assertNotIn("CLAUDE.md", rel_paths)
        # Skill tokens must reflect ~1x (~800 tok), NOT 4x (>2500 tok)
        self.assertLess(data["skills_tokens"], 1800)

        # Symlinked .claudeignore must be refused on --write-claudeignore
        big = ws / "dist"
        big.mkdir(exist_ok=True)
        (big / "blob.js").write_bytes(b"x" * (600 * 1024))
        target_outside = self.home / "outside_ignore"
        target_outside.write_text("untouched\n", encoding="utf-8")
        (ws / ".claudeignore").symlink_to(target_outside)
        r_ign = self.cage(["diet", str(ws), "--write-claudeignore", "--json"])
        self.assertNotEqual(r_ign.returncode, 0, "writing to symlinked .claudeignore must fail")
        self.assertEqual(target_outside.read_text(encoding="utf-8"), "untouched\n")

    def test_t5_w5_08_trace_ping_pong_vs_normal_coding_recovery_and_symlink_protection(self):
        ws_ok = self.make_git_workspace("t5_w5_tr_ok")
        # Normal Read <-> Edit alternation must produce ZERO loop alerts
        for i in range(4):
            self.cage(
                ["hook", "PostToolUse"],
                stdin_text=json.dumps(
                    {
                        "hook_event_name": "PostToolUse",
                        "tool_name": "Read",
                        "tool_input": {"file_path": f"src/f{i}.rs"},
                        "tool_response": {"output": "ok"},
                        "cwd": str(ws_ok),
                    }
                ),
            )
            self.cage(
                ["hook", "PostToolUse"],
                stdin_text=json.dumps(
                    {
                        "hook_event_name": "PostToolUse",
                        "tool_name": "Edit",
                        "tool_input": {"file_path": f"src/f{i}.rs"},
                        "tool_response": {"output": "ok"},
                        "cwd": str(ws_ok),
                    }
                ),
            )
        t_ok = json.loads(self.cage(["trace", "--hours", "1", "--json"]).stdout)
        self.assertEqual(t_ok["loop_alerts"], [], "normal Read/Edit coding must not false-positive")

        # 4 identical failures -> repeated_failure alert; 1 recovery ok -> clears immediately!
        ws_rec = self.make_git_workspace("t5_w5_tr_rec")
        fail_payload = json.dumps(
            {
                "hook_event_name": "PostToolUseFailure",
                "tool_name": "Bash",
                "tool_input": {"command": "cargo build"},
                "error": "build failed",
                "cwd": str(ws_rec),
            }
        )
        for _ in range(4):
            self.cage(["hook", "PostToolUseFailure"], stdin_text=fail_payload)
        t_fail = json.loads(self.cage(["trace", "--hours", "1", "--json"]).stdout)
        self.assertTrue(
            any(a["kind"] == "repeated_failure" and a["tool"] == "Bash" for a in t_fail["loop_alerts"]),
            f"expected repeated_failure alert, got {t_fail['loop_alerts']}",
        )

        # Recover with same command succeeding
        self.cage(
            ["hook", "PostToolUse"],
            stdin_text=json.dumps(
                {
                    "hook_event_name": "PostToolUse",
                    "tool_name": "Bash",
                    "tool_input": {"command": "cargo build"},
                    "tool_response": {"output": "Finished"},
                    "cwd": str(ws_rec),
                }
            ),
        )
        t_rec = json.loads(self.cage(["trace", "--hours", "1", "--json"]).stdout)
        self.assertFalse(
            any(a["kind"] == "repeated_failure" and a["tool"] == "Bash" for a in t_rec["loop_alerts"]),
            "repeated_failure alert must clear immediately after recovery",
        )

        # Erroring ping-pong cycle A -> B -> A -> B -> A -> B (6 turns) -> triggers ping_pong_cycle
        ws_pp = self.make_git_workspace("t5_w5_tr_pp")
        for tool in ("ToolA", "ToolB", "ToolA", "ToolB", "ToolA", "ToolB"):
            self.cage(
                ["hook", "PostToolUseFailure"],
                stdin_text=json.dumps(
                    {
                        "hook_event_name": "PostToolUseFailure",
                        "tool_name": tool,
                        "tool_input": {"x": 1},
                        "error": "boom",
                        "cwd": str(ws_pp),
                    }
                ),
            )
        t_pp = json.loads(self.cage(["trace", "--hours", "1", "--json"]).stdout)
        self.assertTrue(
            any(a["kind"] == "ping_pong_cycle" for a in t_pp["loop_alerts"]),
            f"expected ping_pong_cycle alert, got {t_pp['loop_alerts']}",
        )

        # Symlinked tool-trace.jsonl must NOT overwrite external target
        cfg_dir = self.home / ".config" / "cage"
        cfg_dir.mkdir(parents=True, exist_ok=True)
        trace_file = cfg_dir / "tool-trace.jsonl"
        if trace_file.exists():
            trace_file.unlink()
        ext_target = self.home / "outside_trace.txt"
        ext_target.write_text("PROTECTED\n", encoding="utf-8")
        trace_file.symlink_to(ext_target)
        self.cage(["hook", "PostToolUseFailure"], stdin_text=fail_payload)
        self.assertEqual(ext_target.read_text(encoding="utf-8"), "PROTECTED\n")

    def test_t5_w5_09_doctor_flags_corrupt_mcp_pins_as_fail(self):
        cfg_dir = self.home / ".config" / "cage"
        cfg_dir.mkdir(parents=True, exist_ok=True)
        (cfg_dir / "mcp-pins.json").write_text("{corrupt json", encoding="utf-8")

        res = self.cage(["doctor", "--json"])
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)
        pin_chk = next(c for c in data["checks"] if c["id"] == "DOC-MCP-PINS")
        self.assertEqual(pin_chk["status"], "fail")
