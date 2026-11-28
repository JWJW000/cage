class Cage < Formula
  desc "Runtime guardian & dev control plane for the vibe-coding era"
  homepage "https://github.com/JWJW000/cage"
  version "0.1.0"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/JWJW000/cage/releases/download/v#{version}/cage-aarch64-apple-darwin.tar.gz"
      sha256 "REPLACE_WITH_ARM64_MACOS_SHA256"
    else
      url "https://github.com/JWJW000/cage/releases/download/v#{version}/cage-x86_64-apple-darwin.tar.gz"
      sha256 "REPLACE_WITH_X86_64_MACOS_SHA256"
    end
  end

  on_linux do
    if Hardware::CPU.intel?
      url "https://github.com/JWJW000/cage/releases/download/v#{version}/cage-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "REPLACE_WITH_X86_64_LINUX_SHA256"
    end
  end

  def install
    bin.install "cage"
  end

  test do
    assert_match "cage", shell_output("#{bin}/cage --version")
    output = shell_output("#{bin}/cage guard check 'cargo test'")
    assert_match "ALLOW", output
  end
end
