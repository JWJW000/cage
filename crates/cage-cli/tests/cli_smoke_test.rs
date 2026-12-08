use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn cage_bin() -> &'static str {
    env!("CARGO_BIN_EXE_cage")
}

struct TempEnv {
    root: PathBuf,
    home: PathBuf,
}

impl TempEnv {
    fn new(name: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("cage_cli_wb_{name}_{}_{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let home = root.join("home");
        fs::create_dir_all(&home).unwrap();
        Self { root, home }
    }

    fn cmd(&self) -> Command {
        let mut c = Command::new(cage_bin());
        c.env("HOME", &self.home)
            .env_remove("http_proxy")
            .env_remove("https_proxy")
            .env_remove("all_proxy")
            .env_remove("HTTP_PROXY")
            .env_remove("HTTPS_PROXY")
            .env_remove("ALL_PROXY")
            .env("NO_PROXY", "*");
        c
    }
}

impl Drop for TempEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn init_git_repo(dir: &Path) {
    fs::create_dir_all(dir.join("src")).unwrap();
    let run = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&["init", "-q", "-b", "main"]);
    run(&["config", "user.email", "cli@cage.local"]);
    run(&["config", "user.name", "Cage CLI"]);
    fs::write(dir.join("src/lib.rs"), "pub fn ready() -> bool { false }\n").unwrap();
    fs::write(dir.join(".env"), "MODE=dev\n").unwrap();
    fs::write(dir.join(".gitignore"), ".env\n.env.local\n").unwrap();
    run(&["add", "."]);
    run(&["commit", "-q", "-m", "init"]);
}

#[test]
fn cli_workbench_dispatch_collision_compare_handoff_and_squash_land_e2e() {
    let env = TempEnv::new("e2e");
    let repo = env.root.join("app");
    init_git_repo(&repo);

    // Pin repo & verify list.
    let pin_out = env
        .cmd()
        .args(["repo", "pin", &repo.display().to_string(), "--json"])
        .output()
        .unwrap();
    assert!(pin_out.status.success());
    let pinned: Value = serde_json::from_slice(&pin_out.stdout).unwrap();
    assert_eq!(pinned.as_array().unwrap().len(), 1);

    // Dispatch parallel task 1 (Claude) and task 2 (Codex).
    let d1_out = env
        .cmd()
        .args([
            "dispatch",
            "Implement OAuth flow",
            "--repo",
            &repo.display().to_string(),
            "--agent",
            "claude",
            "--sandbox",
            "workspace",
            "--port",
            "--no-launch",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        d1_out.status.success(),
        "dispatch 1 failed: {}",
        String::from_utf8_lossy(&d1_out.stderr)
    );
    let d1: Value = serde_json::from_slice(&d1_out.stdout).unwrap();
    assert_eq!(d1["ok"], true);
    assert_eq!(d1["worktree"]["branch"], "agent/implement-oauth-flow");
    let wt1 = d1["worktree"]["worktree_path"].as_str().unwrap().to_string();

    let d2_out = env
        .cmd()
        .args([
            "dispatch",
            "Fix token retry",
            "--repo",
            &repo.display().to_string(),
            "--branch",
            "fix/token-retry",
            "--agent",
            "codex",
            "--no-launch",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(d2_out.status.success());
    let d2: Value = serde_json::from_slice(&d2_out.stdout).unwrap();
    let wt2 = d2["worktree"]["worktree_path"].as_str().unwrap().to_string();

    // Edit same file in both parallel worktrees.
    fs::write(Path::new(&wt1).join("src/lib.rs"), "pub fn ready() -> bool { true /* oauth */ }\n").unwrap();
    fs::write(Path::new(&wt2).join("src/lib.rs"), "pub fn ready() -> bool { true /* retry */ }\n").unwrap();

    // Radar detects collision.
    let wt_out = env
        .cmd()
        .args(["wt", "--path", &repo.display().to_string(), "--json"])
        .output()
        .unwrap();
    assert!(wt_out.status.success());
    let radar: Value = serde_json::from_slice(&wt_out.stdout).unwrap();
    assert_eq!(radar["collision_count"], 1);
    assert_eq!(radar["collisions"][0]["file_path"], "src/lib.rs");

    // Cross-worktree compare.
    let cmp_out = env
        .cmd()
        .args(["wt", "compare", &wt1, &wt2, "src/lib.rs", "--json"])
        .output()
        .unwrap();
    assert!(cmp_out.status.success());
    let cmp: Value = serde_json::from_slice(&cmp_out.stdout).unwrap();
    assert!(cmp["patch_a"].as_str().unwrap().contains("oauth"));
    assert!(cmp["patch_b"].as_str().unwrap().contains("retry"));

    // Cross-Agent handoff.
    let ho_out = env
        .cmd()
        .args([
            "sessions",
            "handoff",
            &wt1,
            "--worktree",
            "--to",
            "codex",
            "--note",
            "Finish PKCE tests",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(ho_out.status.success());
    let ho: Value = serde_json::from_slice(&ho_out.stdout).unwrap();
    assert_eq!(ho["ok"], true);
    assert!(ho["prompt_markdown"].as_str().unwrap().contains("Finish PKCE tests"));

    // Dry-run land preview then real squash land + cleanup + delete branch.
    let pre_out = env
        .cmd()
        .args(["wt", "land", &wt1, "--dry-run", "--json"])
        .output()
        .unwrap();
    assert!(pre_out.status.success());
    let pre: Value = serde_json::from_slice(&pre_out.stdout).unwrap();
    assert_eq!(pre["can_land"], true);

    let land_out = env
        .cmd()
        .args([
            "wt",
            "land",
            &wt1,
            "--strategy",
            "squash",
            "-m",
            "feat: implement oauth",
            "--auto-commit",
            "--cleanup",
            "--delete-branch",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        land_out.status.success(),
        "land failed: {}",
        String::from_utf8_lossy(&land_out.stderr)
    );
    let landed: Value = serde_json::from_slice(&land_out.stdout).unwrap();
    assert_eq!(landed["ok"], true);
    assert_eq!(landed["cleaned_up"], true);
    assert_eq!(landed["branch_deleted"], true);
    assert!(fs::read_to_string(repo.join("src/lib.rs")).unwrap().contains("oauth"));

    // wt2 now conflicts with main on src/lib.rs and returns exit code 2 without dirtying main.
    let c2 = env
        .cmd()
        .args(["wt", "commit", &wt2, "-m", "fix retry", "--all", "--json"])
        .output()
        .unwrap();
    assert!(c2.status.success());
    let land2_out = env
        .cmd()
        .args(["wt", "land", &wt2, "--strategy", "squash", "--json"])
        .output()
        .unwrap();
    assert_eq!(land2_out.status.code(), Some(2));
    let land2: Value = serde_json::from_slice(&land2_out.stdout).unwrap();
    assert_eq!(land2["ok"], false);
    assert!(land2["conflicting_files"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v == "src/lib.rs"));

    // Unpin repo cleanly.
    let unpin = env
        .cmd()
        .args(["repo", "unpin", &repo.display().to_string(), "--json"])
        .output()
        .unwrap();
    assert!(unpin.status.success());
}

#[test]
fn cli_checkpoint_sandbox_guard_hook_gate_and_status_smoke() {
    let env = TempEnv::new("safety");
    let repo = env.root.join("repo");
    init_git_repo(&repo);

    // Status & non-TTY TUI smoke.
    let st = env
        .cmd()
        .current_dir(&repo)
        .args(["status", "--json"])
        .output()
        .unwrap();
    assert!(st.status.success());
    let st_v: Value = serde_json::from_slice(&st.stdout).unwrap();
    assert!(st_v["worktrees"]["total_repos"].as_u64().unwrap() >= 1);

    let tui_out = env.cmd().current_dir(&repo).arg("tui").output().unwrap();
    assert!(tui_out.status.success());

    // Checkpoint create -> edit -> restore.
    let ck = env
        .cmd()
        .args(["checkpoint", "create", &repo.display().to_string(), "--label", "before-edit", "--json"])
        .output()
        .unwrap();
    assert!(ck.status.success());
    let ck_v: Value = serde_json::from_slice(&ck.stdout).unwrap();
    let ck_id = ck_v["checkpoint"]["id"].as_str().unwrap().to_string();

    fs::write(repo.join("src/lib.rs"), "BROKEN\n").unwrap();
    let rs = env
        .cmd()
        .args(["checkpoint", "restore", &ck_id, "--path", &repo.display().to_string(), "--json"])
        .output()
        .unwrap();
    assert!(rs.status.success());
    assert!(fs::read_to_string(repo.join("src/lib.rs")).unwrap().contains("ready()"));

    // Sandbox dry-run JSON.
    let sb = env
        .cmd()
        .current_dir(&repo)
        .args(["run", "--profile", "review", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert!(sb.status.success());
    let sb_v: Value = serde_json::from_slice(&sb.stdout).unwrap();
    assert_eq!(sb_v["profile"], "review");

    // Guard check blocks destructive command.
    let blk = env
        .cmd()
        .args(["guard", "check", "rm -rf /", "--json"])
        .output()
        .unwrap();
    assert_eq!(blk.status.code(), Some(2));

    // Hook stdin evaluation blocks destructive Bash payload.
    let mut child = env
        .cmd()
        .args(["hook", "PreToolUse"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        let payload = r#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"rm -rf ~/.ssh"}}"#;
        child.stdin.take().unwrap().write_all(payload.as_bytes()).unwrap();
    }
    let hook_out = child.wait_with_output().unwrap();
    assert_eq!(hook_out.status.code(), Some(2));

    // Pre-commit gate passes on clean repo, blocks on staged secret.
    let gate_ok = env
        .cmd()
        .args(["gate", "pre-commit", &repo.display().to_string(), "--json"])
        .output()
        .unwrap();
    assert!(gate_ok.status.success());

    let fake_sk = format!("{}{}", "sk-ant-api03-", "SmokeCliLeakSecret1234567890abcd");
    fs::write(repo.join("src/leak.rs"), format!("const K: &str = \"{fake_sk}\";\n")).unwrap();
    assert!(Command::new("git")
        .current_dir(&repo)
        .args(["add", "src/leak.rs"])
        .status()
        .unwrap()
        .success());
    let gate_bad = env
        .cmd()
        .args(["gate", "pre-commit", &repo.display().to_string(), "--json"])
        .output()
        .unwrap();
    assert_eq!(gate_bad.status.code(), Some(2));
}
