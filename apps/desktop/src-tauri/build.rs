use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    stage_bastion_cli_sidecar();
    tauri_build::build();
}

fn stage_bastion_cli_sidecar() {
    println!("cargo:rerun-if-env-changed=BASTION_CLI_BIN");
    println!("cargo:rerun-if-changed=../../../crates/bastion-cli/Cargo.toml");
    println!("cargo:rerun-if-changed=../../../crates/bastion-cli/src");
    println!("cargo:rerun-if-changed=../../../crates/bastion-core/Cargo.toml");
    println!("cargo:rerun-if-changed=../../../crates/bastion-core/src");

    let manifest_dir = PathBuf::from(
        env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR should be set"),
    );
    let target = env::var("TARGET").expect("TARGET should be set");
    let host = env::var("HOST").unwrap_or_else(|_| target.clone());
    let profile = env::var("PROFILE").unwrap_or_else(|_| "debug".to_string());
    let exe_suffix = if target.contains("windows") { ".exe" } else { "" };

    let bin_dir = manifest_dir.join("binaries");
    fs::create_dir_all(&bin_dir).expect("failed to create binaries directory");
    let dest = bin_dir.join(format!("bastion-{target}{exe_suffix}"));

    if let Some(cli_bin) = env::var_os("BASTION_CLI_BIN")
        .map(PathBuf::from)
        .filter(|p| p.is_file())
    {
        copy_executable(&cli_bin, &dest);
        return;
    }

    let raw_root = manifest_dir.join("../../..");
    let repo_root = raw_root.canonicalize().unwrap_or(raw_root);
    let root_manifest = repo_root.join("Cargo.toml");
    let root_target_dir = repo_root.join("target");
    fs::create_dir_all(&root_target_dir).expect("failed to create workspace target directory");

    let cargo = env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let mut cmd = Command::new(cargo);
    cmd.arg("build")
        .arg("--manifest-path")
        .arg(&root_manifest)
        .arg("--target-dir")
        .arg(&root_target_dir)
        .arg("-p")
        .arg("bastion-cli");

    if profile == "release" {
        cmd.arg("--release");
    }
    if target != host {
        cmd.arg("--target").arg(&target);
    }

    for var in [
        "RUSTC_WORKSPACE_WRAPPER",
        "RUSTC_WRAPPER",
        "CLIPPY_ARGS",
        "CARGO_ENCODED_RUSTFLAGS",
        "RUSTFLAGS",
        "CARGO_TARGET_DIR",
        "CARGO_BUILD_TARGET",
    ] {
        cmd.env_remove(var);
    }

    let status = cmd
        .status()
        .expect("failed to invoke cargo to build bastion-cli sidecar");
    assert!(
        status.success(),
        "failed to build bastion-cli sidecar (exit code: {:?})",
        status.code()
    );

    let profile_dir = if profile == "release" { "release" } else { "debug" };
    let built_bin = if target != host {
        root_target_dir
            .join(&target)
            .join(profile_dir)
            .join(format!("bastion{exe_suffix}"))
    } else {
        root_target_dir
            .join(profile_dir)
            .join(format!("bastion{exe_suffix}"))
    };
    assert!(
        built_bin.is_file(),
        "expected built bastion-cli binary at {}",
        built_bin.display()
    );

    copy_executable(&built_bin, &dest);
}

fn copy_executable(src: &Path, dest: &Path) {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).expect("failed to create sidecar parent directory");
    }
    fs::copy(src, dest).unwrap_or_else(|e| {
        panic!(
            "failed to copy bastion-cli sidecar from {} to {}: {e}",
            src.display(),
            dest.display()
        )
    });
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(dest)
            .expect("failed to read sidecar metadata")
            .permissions();
        perms.set_mode(0o755);
        fs::set_permissions(dest, perms).expect("failed to set sidecar executable permissions");
    }
}
