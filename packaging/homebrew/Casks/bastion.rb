cask "bastion" do
  version "0.16.1"
  # SHA256 checksum is computed from the built DMG and rendered by
  # `.github/workflows/release.yml` (published as `homebrew-sha256.txt` and
  # ready-to-apply manifests on each GitHub Release).
  sha256 "d1b599913fd725cf527b1eba53cbfd6bef84829ddbc2cf63aaba395f79fdfaf4"

  url "https://github.com/JWJW000/cage/releases/download/v#{version}/Bastion-v#{version}-macos-arm64.dmg"
  name "Bastion"
  desc "Native macOS SSH, SFTP, Remote Desktop, and Port Forwarding Workbench"
  homepage "https://github.com/JWJW000/cage"

  depends_on arch: :arm64
  auto_updates true

  # Homebrew Cask `conflicts_with` only accepts `:cask` tokens; the Formula
  # (`packaging/homebrew/bastion.rb`) declares `conflicts_with cask: "bastion"`.
  app "Bastion.app"
  binary "#{appdir}/Bastion.app/Contents/MacOS/bastion"

  caveats <<~EOS
    Bastion.app bundles the `bastion` CLI binary at `bin/bastion`.
    If the `bastion` formula is installed, run `brew uninstall bastion` first to avoid binary conflicts.
  EOS

  zap trash: [
    "~/Library/Application Support/dev.bastionapp.desktop",
    "~/Library/Caches/dev.bastionapp.desktop",
    "~/.config/bastion",
  ]
end
