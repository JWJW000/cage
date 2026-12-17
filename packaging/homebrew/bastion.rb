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
      sha256 "595a25bea3ae1852b72014ed215863443d22046ead48ba2c192614cadc025f52"
    end

    on_intel do
      url "https://github.com/JWJW000/cage/releases/download/v#{version}/bastion-x86_64-apple-darwin.tar.gz"
      sha256 "2ad67ff0d1e2e7b0f556d2aad05c1ddbeeffdd3cfce62522f3242fb350d2a644"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/JWJW000/cage/releases/download/v#{version}/bastion-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "3f6c9c031753f4372bbe8e216c79827310c16f720c40357a80f11d256ebc8ee8"
    end

    on_intel do
      url "https://github.com/JWJW000/cage/releases/download/v#{version}/bastion-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "87d4a920b781d52b2d28a052d630303c65c75b6f313c2e7cca9807cf2a8d9f98"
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
