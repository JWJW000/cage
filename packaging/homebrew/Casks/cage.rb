cask "cage" do
  version "0.6.0"
  sha256 "dce00df95bf1ffbe3925fcd22132405015b02feee2cc8bfadc2ecf79fa4f28e6"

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
