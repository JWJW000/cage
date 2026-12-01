class Cage < Formula
  desc "Zero-telemetry runtime guardian & AI coding agent control plane"
  homepage "https://github.com/JWJW000/cage"
  version "0.5.0"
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

  def caveats
    <<~EOS
      Get started with:
        cage status
        cage tui
        cage mcp scan
        cage orphans --dry-run

      On macOS, you can also install the menubar desktop app (with bundled CLI):
        brew install --cask JWJW000/tap/cage
    EOS
  end

  test do
    assert_match "0.5.0", shell_output("#{bin}/cage --version")
    output = shell_output("#{bin}/cage guard check 'cargo test'")
    assert_match "ALLOW", output
    cost_json = shell_output("#{bin}/cage cost --json")
    assert_match '"total"', cost_json
  end
end
