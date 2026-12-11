class Bastion < Formula
  desc "Native Rust SSH, SFTP, and Port Forwarding Workbench CLI"
  homepage "https://github.com/JWJW000/cage"
  version "0.11.3"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/JWJW000/cage/releases/download/v#{version}/bastion-aarch64-apple-darwin.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    else
      url "https://github.com/JWJW000/cage/releases/download/v#{version}/bastion-x86_64-apple-darwin.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
  end

  on_linux do
    url "https://github.com/JWJW000/cage/releases/download/v#{version}/bastion-x86_64-unknown-linux-gnu.tar.gz"
    sha256 "0000000000000000000000000000000000000000000000000000000000000000"
  end

  def install
    bin.install "bastion"
  end

  test do
    assert_match "bastion", shell_output("#{bin}/bastion --version")
  end
end
