cask "cage" do
  version "0.8.0"
  sha256 "848cefc464d217fa9b7cda99cc06f27c5aeb803f5378ec8175263186a1cea1ec"

  url "https://github.com/JWJW000/cage/releases/download/v#{version}/Cage-v#{version}-macos-arm64.dmg"
  name "Cage"
  desc "Zero-telemetry macOS menubar control plane & runtime guardian for coding agents"
  homepage "https://github.com/JWJW000/cage"

  depends_on macos: ">= :ventura"
  depends_on arch: :arm64
  conflicts_with formula: "cage"

  app "Cage.app"
  binary "#{appdir}/Cage.app/Contents/MacOS/cage"

  uninstall quit:      "dev.cageapp.desktop",
            launchctl: "dev.cageapp.desktop"

  zap trash: [
    "~/.config/cage",
    "~/Library/Application Support/dev.cageapp.desktop",
    "~/Library/LaunchAgents/dev.cageapp.desktop.plist",
    "~/Library/Preferences/dev.cageapp.desktop.plist",
  ]
end
