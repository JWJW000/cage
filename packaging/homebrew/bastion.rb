class Bastion < Formula
  desc "Native Rust SSH, SFTP, Remote Desktop, and Port Forwarding Workbench CLI"
  homepage "https://github.com/JWJW000/cage"
  version "0.16.0"
  license "MIT"

  # SHA256 checksums are computed from built release archives and rendered by
  # `.github/workflows/release.yml` (published as `homebrew-sha256.txt` and
  # ready-to-apply manifests on each GitHub Release).
  on_macos do
    on_arm do
      url "https://github.com/JWJW000/cage/releases/download/v#{version}/bastion-aarch64-apple-darwin.tar.gz"
      sha256 "417ca2089ec7e3e0d8c71f1415965831d3ffea61ee24fb8a8336b52310f6f2ff"
    end

    on_intel do
      url "https://github.com/JWJW000/cage/releases/download/v#{version}/bastion-x86_64-apple-darwin.tar.gz"
      sha256 "edce9d3bba8ca741d2f8572a6d297414713a1ec949d0a83ceb6c697e8169f275"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/JWJW000/cage/releases/download/v#{version}/bastion-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "4b57768227c191d5acf607399bc8fa2eb8dc87897426929f9196c38964700fd7"
    end

    on_intel do
      url "https://github.com/JWJW000/cage/releases/download/v#{version}/bastion-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "8ddc6b775b5c1bb244f270d1acda792d7930b8695f41b77dc92899f6d6680f62"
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
