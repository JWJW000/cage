class Bastion < Formula
  desc "Native Rust SSH, SFTP, Remote Desktop, and Port Forwarding Workbench CLI"
  homepage "https://github.com/JWJW000/cage"
  version "0.17.0"
  license "MIT"

  # SHA256 checksums are computed from built release archives and rendered by
  # `.github/workflows/release.yml` (published as `homebrew-sha256.txt` and
  # ready-to-apply manifests on each GitHub Release).
  on_macos do
    on_arm do
      url "https://github.com/JWJW000/cage/releases/download/v#{version}/bastion-aarch64-apple-darwin.tar.gz"
      sha256 "0f67ddcdfba8fcdfa6ec670cfdf8f8fa3282d5e0917a415e0c032b7a28ca8eb9"
    end

    on_intel do
      url "https://github.com/JWJW000/cage/releases/download/v#{version}/bastion-x86_64-apple-darwin.tar.gz"
      sha256 "011ec3857689295896adc8ea75935c7244967f6b7c286418c021a7c93a067123"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/JWJW000/cage/releases/download/v#{version}/bastion-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "31bb97ce6742e3680019d9c492d1aa03603c0d41195d7cd8d3b6eee96c1d3959"
    end

    on_intel do
      url "https://github.com/JWJW000/cage/releases/download/v#{version}/bastion-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "7c68ce54237475e85c9cf7a209218e940cc3122b647057907e0172bd10659c5a"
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
