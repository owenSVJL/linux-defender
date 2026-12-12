#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN_DIR="${HOME}/.local/bin"
APP_DIR="${HOME}/.local/share/applications"
ICON_DIR="${HOME}/.local/share/icons/hicolor/scalable/apps"
UNIT_DIR="${HOME}/.config/systemd/user"

cd "$ROOT"
cargo build --release

install -Dm755 target/release/linux-defender "$BIN_DIR/linux-defender"
install -Dm644 assets/linux-defender.svg "$ICON_DIR/linux-defender.svg"
install -Dm644 scripts/linux-defender.desktop "$APP_DIR/linux-defender.desktop"
install -Dm644 scripts/linux-defender-scan.service "$UNIT_DIR/linux-defender-scan.service"
install -Dm644 scripts/linux-defender-scan.timer "$UNIT_DIR/linux-defender-scan.timer"

if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database "$APP_DIR" || true
fi
if command -v systemctl >/dev/null 2>&1; then
  systemctl --user daemon-reload || true
fi

echo "Installed Linux Defender in $BIN_DIR/linux-defender"
echo "Enable the daily scan with: systemctl --user enable --now linux-defender-scan.timer"
