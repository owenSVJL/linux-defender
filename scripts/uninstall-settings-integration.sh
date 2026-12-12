#!/usr/bin/env bash
# Remove the Linux Defender / VPN & privacy shortcuts from GNOME Settings'
# Privacy & Security panel and restore the original system files.
set -euo pipefail

OVERLAY="/usr/local/share/linux-defender/privacy-overlay"
WRAPPER="/usr/local/bin/gnome-control-center"
HANDLER="/usr/share/applications/linux-defender-uri.desktop"
ICON="/usr/local/share/icons/hicolor/scalable/apps/linux-defender.svg"

if [ -e "$WRAPPER" ] && grep -q 'linux-defender-settings-integration' "$WRAPPER" 2>/dev/null; then
  echo "Removing the gnome-control-center wrapper…"
  sudo rm -f "$WRAPPER"
fi

echo "Removing the overlay…"
sudo rm -rf "$OVERLAY"

if [ -f "$HANDLER" ]; then
  echo "Removing the linuxdefender:// handler…"
  sudo rm -f "$HANDLER"
fi

if [ -f "$ICON" ]; then
  echo "Removing the system icon…"
  sudo rm -f "$ICON"
fi

# Forget the custom scheme association (ignore errors if absent).
python3 - "$HOME/.config/mimeapps.list" <<'PY' || true
import os, sys
path = sys.argv[1]
if not os.path.exists(path):
    raise SystemExit(0)
lines = open(path, encoding="utf-8").read().splitlines(True)
out = [l for l in lines if "x-scheme-handler/linuxdefender" not in l]
if len(out) != len(lines):
    open(path, "w", encoding="utf-8").writelines(out)
PY

if command -v update-desktop-database >/dev/null 2>&1; then
  sudo update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
  # Drop the per-user cache entry created by the handler.
  update-desktop-database "$HOME/.local/share/applications" >/dev/null 2>&1 || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  sudo gtk-update-icon-cache -f -t /usr/local/share/icons/hicolor >/dev/null 2>&1 || true
fi

echo "Removed. GNOME Settings is back to its original state."
