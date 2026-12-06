cask "cage" do
  version "0.7.0"
  sha256 "6d77b6b930cf78cc38ced2ec2afe6e575aab72200823cdbab68912cf9f9caff3"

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
