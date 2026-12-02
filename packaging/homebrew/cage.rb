class Cage < Formula
  desc "Zero-telemetry runtime guardian & AI coding agent control plane"
  homepage "https://github.com/JWJW000/cage"
  version "0.6.0"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/JWJW000/cage/releases/download/v#{version}/cage-aarch64-apple-darwin.tar.gz"
      sha256 "2533c435ac8b548f91e09081351084cdc59c828d0fbe75495b60065f548770af"
    else
      url "https://github.com/JWJW000/cage/releases/download/v#{version}/cage-x86_64-apple-darwin.tar.gz"
      sha256 "a5ea0ee3e698703f6e162f37db79399c5aff29217eb20bd87df6febb99e1f0fa"
    end
  end

  on_linux do
    if Hardware::CPU.intel?
      url "https://github.com/JWJW000/cage/releases/download/v#{version}/cage-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "77b6a20fd832de4e58a1020122b3ab0b39bfe3e0a0d689dea7387a4517b386e6"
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
    assert_match "0.6.0", shell_output("#{bin}/cage --version")
    output = shell_output("#{bin}/cage guard check 'cargo test'")
    assert_match "ALLOW", output
    cost_json = shell_output("#{bin}/cage cost --json")
    assert_match '"total"', cost_json
  end
end
