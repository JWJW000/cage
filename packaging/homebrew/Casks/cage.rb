cask "cage" do
  version "0.5.0"
  sha256 "REPLACE_WITH_MACOS_ARM64_DMG_SHA256"

  url "https://github.com/JWJW000/cage/releases/download/v#{version}/Cage-v#{version}-macos-arm64.dmg"
  name "Cage"
  desc "Zero-telemetry macOS menubar control plane & runtime guardian for coding agents"
  homepage "https://github.com/JWJW000/cage"

  depends_on macos: ">= :ventura"
  depends_on arch: :arm64

  app "Cage.app"
  binary "#{appdir}/Cage.app/Contents/MacOS/cage"

  zap trash: [
    "~/.config/cage",
    "~/Library/Application Support/dev.cageapp.desktop",
    "~/Library/Preferences/dev.cageapp.desktop.plist",
  ]
end
