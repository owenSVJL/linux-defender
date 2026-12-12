#!/usr/bin/env bash
# Add "Linux Defender" and "VPN & privacy" shortcuts to GNOME Settings'
# Privacy & Security panel.
#
# GNOME 48 does not support third-party panels, so this script injects one row
# into the existing privacy panel through G_RESOURCE_OVERLAYS, and installs a
# thin wrapper around gnome-control-center that enables the overlay.
#
# Everything is reversible with uninstall-settings-integration.sh.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OVERLAY="/usr/local/share/linux-defender/privacy-overlay"
RESOURCE_PREFIX="/org/gnome/control-center"
WRAPPER="/usr/local/bin/gnome-control-center"
HANDLER="/usr/share/applications/linux-defender-uri.desktop"
BIN="$HOME/.local/bin/linux-defender"
ICON_SRC="$ROOT/assets/linux-defender.svg"
ICON_DST="/usr/local/share/icons/hicolor/scalable/apps/linux-defender.svg"

if ! command -v gresource >/dev/null 2>&1; then
  echo "error: gresource is missing (install libglib2.0-bin)" >&2
  exit 1
fi
if [ ! -x /usr/bin/gnome-control-center ]; then
  echo "error: gnome-control-center not found" >&2
  exit 1
fi
if [ ! -x "$BIN" ]; then
  echo "error: $BIN not found — run scripts/install.sh first" >&2
  exit 1
fi
if [ -e "$WRAPPER" ] && ! grep -q 'linux-defender-settings-integration' "$WRAPPER" 2>/dev/null; then
  echo "error: $WRAPPER already exists and is not managed by Linux Defender" >&2
  exit 1
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo "Extracting the GNOME privacy panel UI…"
gresource extract /usr/bin/gnome-control-center \
  "$RESOURCE_PREFIX/privacy/cc-privacy-panel.ui" > "$TMP/privacy.ui"

python3 - "$TMP/privacy.ui" "$TMP/privacy.patched.ui" <<'PY'
import sys

src, out = sys.argv[1], sys.argv[2]
s = open(src, encoding="utf-8").read()
anchor = "security_page</lookup></binding></object></child></object></child>"
if anchor not in s:
    sys.exit(
        "error: unsupported gnome-control-center layout "
        "(privacy panel anchor not found). Nothing was changed."
    )
if "Linux Defender</property>" in s:
    # Already patched (for example the extracted resource was overlaid).
    open(out, "w", encoding="utf-8").write(s)
    raise SystemExit(0)

def row(title, subtitle, icon, uri):
    return (
        '<child><object class="AdwActionRow">'
        f'<property name="title">{title}</property>'
        f'<property name="subtitle" translatable="yes">{subtitle}</property>'
        f'<property name="icon-name">{icon}</property>'
        '<child type="suffix"><object class="GtkLinkButton">'
        '<property name="label" translatable="yes">Open</property>'
        f'<property name="uri">{uri}</property>'
        '</object></child>'
        '</object></child>'
    )

group = (
    '<child><object class="AdwPreferencesGroup">'
    '<property name="title" translatable="yes">Antivirus &amp;amp; VPN</property>'
    + row(
        "Linux Defender",
        "Open the antivirus and check your device",
        "linux-defender",
        "linuxdefender://open",
    )
    + row(
        "VPN &amp;amp; privacy",
        "Connect through your own WireGuard or OpenVPN servers",
        "network-vpn-symbolic",
        "linuxdefender://vpn",
    )
    + '</object></child>'
)
s = s.replace(anchor, anchor + group, 1)
open(out, "w", encoding="utf-8").write(s)
PY

echo "Installing the overlay and icon…"
sudo install -Dm644 "$TMP/privacy.patched.ui" \
  "$OVERLAY/privacy/cc-privacy-panel.ui"
if [ -f "$ICON_SRC" ]; then
  sudo install -Dm644 "$ICON_SRC" "$ICON_DST"
fi

echo "Installing the gnome-control-center wrapper…"
sudo tee "$WRAPPER" >/dev/null <<'EOF'
#!/bin/sh
# linux-defender-settings-integration
# Applies the Linux Defender row to GNOME Settings' Privacy & Security panel.
# Skipped automatically if gnome-control-center is newer than the overlay
# (for example after a system update), so Settings always starts normally.
OVERLAY="/usr/local/share/linux-defender/privacy-overlay"
REAL="/usr/bin/gnome-control-center"
UI="$OVERLAY/privacy/cc-privacy-panel.ui"
if [ -r "$UI" ] && [ ! "$REAL" -nt "$UI" ]; then
  export G_RESOURCE_OVERLAYS="/org/gnome/control-center=$OVERLAY"
fi
exec "$REAL" "$@"
EOF
sudo chmod 755 "$WRAPPER"

echo "Installing the linuxdefender:// handler…"
sudo tee "$HANDLER" >/dev/null <<EOF
[Desktop Entry]
Type=Application
Name=Linux Defender
Comment=Open Linux Defender
Exec=$BIN %u
Icon=linux-defender
Terminal=false
NoDisplay=true
MimeType=x-scheme-handler/linuxdefender;
EOF

# Remove the user-level duplicate created during testing, if any.
rm -f "$HOME/.local/share/applications/linux-defender-uri.desktop"

if command -v update-desktop-database >/dev/null 2>&1; then
  sudo update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
  # Drop stale entries left by an older per-user handler.
  update-desktop-database "$HOME/.local/share/applications" >/dev/null 2>&1 || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  sudo gtk-update-icon-cache -f -t /usr/local/share/icons/hicolor >/dev/null 2>&1 || true
fi

xdg-mime default linux-defender-uri.desktop x-scheme-handler/linuxdefender
echo -n "Scheme handler: "
xdg-mime query default x-scheme-handler/linuxdefender

echo
echo "Done. Open Settings → Privacy & Security: an “Antivirus & VPN” group"
echo "now lists “Linux Defender” and “VPN & privacy”. Click “Open” to launch"
echo "the antivirus or jump straight to the self-hosted VPN page."
echo "Undo with: ./scripts/uninstall-settings-integration.sh"
