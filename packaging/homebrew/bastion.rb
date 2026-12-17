class Bastion < Formula
  desc "Native Rust SSH, SFTP, Remote Desktop, and Port Forwarding Workbench CLI"
  homepage "https://github.com/JWJW000/cage"
  version "0.16.1"
  license "MIT"

  # SHA256 checksums are computed from built release archives and rendered by
  # `.github/workflows/release.yml` (published as `homebrew-sha256.txt` and
  # ready-to-apply manifests on each GitHub Release).
  on_macos do
    on_arm do
      url "https://github.com/JWJW000/cage/releases/download/v#{version}/bastion-aarch64-apple-darwin.tar.gz"
      sha256 "PLACEHOLDER_DARWIN_ARM64_SHA256"
    end

    on_intel do
      url "https://github.com/JWJW000/cage/releases/download/v#{version}/bastion-x86_64-apple-darwin.tar.gz"
      sha256 "PLACEHOLDER_DARWIN_X86_64_SHA256"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/JWJW000/cage/releases/download/v#{version}/bastion-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "PLACEHOLDER_LINUX_ARM64_SHA256"
    end

    on_intel do
      url "https://github.com/JWJW000/cage/releases/download/v#{version}/bastion-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "PLACEHOLDER_LINUX_X86_64_SHA256"
    end
  end

  conflicts_with cask: "bastion", because: "both install the `bastion` CLI binary"

  def install
    bin.install "bastion"
  end

  test do
    assert_match "bastion", shell_output("#{bin}/bastion --version")
  end
end
