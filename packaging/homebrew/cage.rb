class Cage < Formula
  desc "Zero-telemetry runtime guardian & AI coding agent control plane"
  homepage "https://github.com/JWJW000/cage"
  version "0.8.0"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/JWJW000/cage/releases/download/v#{version}/cage-aarch64-apple-darwin.tar.gz"
      sha256 "1cebd2a93701599a8aeafc3a0904b0c6da7eb0454e510f1058e54a39b16ba363"
    else
      url "https://github.com/JWJW000/cage/releases/download/v#{version}/cage-x86_64-apple-darwin.tar.gz"
      sha256 "9e44005046f92f82e28576b5d413e1a3e6b4014f3ade9ba6c0176ef069fee1e7"
    end
  end

  on_linux do
    depends_on arch: :x86_64
    if Hardware::CPU.intel?
      url "https://github.com/JWJW000/cage/releases/download/v#{version}/cage-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "ff6aad2f4d9f09c48ccd46e177178b40c5ca5b55ff0c03049a27fc038f9dfcf2"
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

      On macOS, to switch to the menubar desktop app (which bundles the CLI):
        brew uninstall cage && brew install --cask JWJW000/tap/cage
    EOS
  end

  test do
    assert_match "0.8.0", shell_output("#{bin}/cage --version")
    output = shell_output("#{bin}/cage guard check 'cargo test'")
    assert_match "ALLOW", output
    cost_json = shell_output("#{bin}/cage cost --json")
    assert_match '"total"', cost_json
  end
end
