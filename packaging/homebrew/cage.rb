class Cage < Formula
  desc "Zero-telemetry runtime guardian & AI coding agent control plane"
  homepage "https://github.com/JWJW000/cage"
  version "0.8.0"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/JWJW000/cage/releases/download/v#{version}/cage-aarch64-apple-darwin.tar.gz"
      sha256 "eb7ae11febdd3aa362cf91190e10895c7dff418c67d776b076fbdf49488aabfc"
    else
      url "https://github.com/JWJW000/cage/releases/download/v#{version}/cage-x86_64-apple-darwin.tar.gz"
      sha256 "7670846835f2838c87d8dbc3489c969f5840dcd8c8af8a2b3f8c149f32c58eb8"
    end
  end

  on_linux do
    depends_on arch: :x86_64
    if Hardware::CPU.intel?
      url "https://github.com/JWJW000/cage/releases/download/v#{version}/cage-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "c76eb37da90a99223c9c640e028d6f869f8f59e5813f209ff5da62f616e6a7a6"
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
