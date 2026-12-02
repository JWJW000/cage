cask "cage" do
  version "0.6.0"
  sha256 "ed94bcd9c4ac7b6ddaa1804e1d91691ed8221e7c7a17b1417298a5242ec4feee"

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
