#!/usr/bin/env bash
# Bootstrap a WireGuard server from one of the generated Linux Defender
# bundles. Run as root on the server:
#
#     sudo ./install.sh
#
# It installs WireGuard, enables IPv4 forwarding and NAT, starts wg-quick@wg0
# and prints the public IP to put in endpoints.tsv on your computer.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [ "$(id -u)" -ne 0 ]; then
  echo "error: run this script as root (sudo ./install.sh)" >&2
  exit 1
fi

if [ ! -f "$HERE/wg0.conf" ]; then
  echo "error: wg0.conf not found next to this script" >&2
  exit 1
fi

echo "Installing WireGuard…"
if command -v apt-get >/dev/null 2>&1; then
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y wireguard wireguard-tools iptables curl
elif command -v dnf >/dev/null 2>&1; then
  dnf install -y wireguard-tools iptables curl
elif command -v yum >/dev/null 2>&1; then
  yum install -y wireguard-tools iptables curl
elif command -v pacman >/dev/null 2>&1; then
  pacman -Sy --noconfirm wireguard-tools iptables curl
elif command -v apk >/dev/null 2>&1; then
  apk add --no-cache wireguard-tools iptables curl
else
  echo "error: unsupported package manager; install wireguard-tools + iptables" >&2
  exit 1
fi

if ! command -v wg >/dev/null 2>&1 || ! command -v wg-quick >/dev/null 2>&1; then
  echo "error: wg/wg-quick still missing after installation" >&2
  exit 1
fi

IFACE="$(ip route show default | awk '/default/ {print $5; exit}')"
if [ -z "$IFACE" ]; then
  echo "error: cannot detect the default network interface" >&2
  exit 1
fi

if [ -f /etc/wireguard/wg0.conf ]; then
  BACKUP="/etc/wireguard/wg0.conf.bak.$(date +%Y%m%d-%H%M%S)"
  echo "Existing wg0.conf found, backing it up to $BACKUP"
  cp -a /etc/wireguard/wg0.conf "$BACKUP"
fi

install -d -m700 /etc/wireguard
install -m600 "$HERE/wg0.conf" /etc/wireguard/wg0.conf
# wg-quick runs PostUp/PostDown through a shell, so the interface substitution
# is enough to make NAT work on eth0, ens3, enp1s0, etc.
sed -i "s/__IFACE__/$IFACE/g" /etc/wireguard/wg0.conf

cat > /etc/sysctl.d/99-linux-defender-wireguard.conf <<EOF
net.ipv4.ip_forward = 1
EOF
sysctl --system >/dev/null

systemctl enable wg-quick@wg0 >/dev/null 2>&1 || true
systemctl restart wg-quick@wg0

if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
  ufw allow 51820/udp >/dev/null || true
  ufw route allow in on wg0 out on "$IFACE" >/dev/null 2>&1 || true
fi

if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  firewall-cmd --permanent --add-port=51820/udp >/dev/null || true
  firewall-cmd --permanent --add-masquerade >/dev/null || true
  firewall-cmd --reload >/dev/null || true
fi

PUBIP="$(curl -fsS --max-time 8 https://api.ipify.org 2>/dev/null || true)"
if [ -z "$PUBIP" ]; then
  PUBIP="$(ip route get 1.1.1.1 2>/dev/null | awk '/src/ {for (i=1;i<=NF;i++) if ($i=="src") {print $(i+1); exit}}' || true)"
fi

echo
echo "WireGuard server is running on UDP/51820 (interface $IFACE)."
echo "Public IP: ${PUBIP:-unknown}"
echo
echo "On your computer, set this in endpoints.tsv for this location:"
echo "    <LOCATION_CODE>|${PUBIP:-<server-public-ip>}"
echo
echo "Then run scripts/vpn/finalize-deployment.sh --test"
echo "Remember to allow inbound UDP/51820 in your cloud firewall."
