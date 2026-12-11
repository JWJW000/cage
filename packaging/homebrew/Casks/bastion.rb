cask "bastion" do
  version "0.11.1"
  sha256 "0000000000000000000000000000000000000000000000000000000000000000"

  url "https://github.com/JWJW000/cage/releases/download/v#{version}/Bastion-v#{version}-macos-arm64.dmg"
  name "Bastion"
  desc "Native macOS SSH, SFTP, and Port Forwarding Workbench"
  homepage "https://github.com/JWJW000/cage"

  depends_on arch: :arm64

  app "Bastion.app"
  binary "#{appdir}/Bastion.app/Contents/MacOS/bastion"

  zap trash: [
    "~/Library/Application Support/dev.bastionapp.desktop",
    "~/Library/Caches/dev.bastionapp.desktop",
    "~/.config/bastion",
  ]
end
