#!/usr/bin/env bash
# Generate 10 ready-to-deploy WireGuard locations for Linux Defender.
#
# Output (private, chmod 700/600):
#   ~/.config/linux-defender/vpn-deploy/
#     clients/CA.conf … US.conf      client profiles to import
#     servers/CA/…                    server bundle to copy to each VPS
#     endpoints.tsv                  fill with the public IP of each server
#     servers.tsv                    fill with SSH targets (optional remote deploy)
#     locations.tsv                  catalog (code, country, city, subnet, name)
#
# Keys never leave this machine except inside the server bundle you upload.
# Use --force to regenerate everything (invalidates the old keys).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

if [ -n "${LDEF_VPN_DEPLOY_DIR:-}" ]; then
  DEPLOY_DIR="$LDEF_VPN_DEPLOY_DIR"
elif [ -n "${LDEF_HOME:-}" ]; then
  DEPLOY_DIR="$LDEF_HOME/config/vpn-deploy"
else
  DEPLOY_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/linux-defender/vpn-deploy"
fi

FORCE=0
for arg in "$@"; do
  case "$arg" in
    --force) FORCE=1 ;;
    -h|--help)
      echo "Usage: $0 [--force]"
      echo "Deploy directory: $DEPLOY_DIR"
      exit 0
      ;;
    *) echo "Unknown option: $arg" >&2; exit 2 ;;
  esac
done

if ! command -v wg >/dev/null 2>&1; then
  echo "error: wg is missing. Install it with: sudo apt install wireguard-tools" >&2
  exit 1
fi

if [ -d "$DEPLOY_DIR" ] && [ -n "$(ls -A "$DEPLOY_DIR" 2>/dev/null || true)" ]; then
  if [ "$FORCE" -ne 1 ]; then
    echo "error: $DEPLOY_DIR already contains a deployment." >&2
    echo "       Re-run with --force to regenerate it (old keys will stop working)." >&2
    exit 1
  fi
  rm -rf "$DEPLOY_DIR"
fi

umask 077
mkdir -p "$DEPLOY_DIR/clients" "$DEPLOY_DIR/servers"

LOCATIONS=(
  "CA|Canada|Montréal"
  "JP|Japan|Tokyo"
  "MX|Mexico|Mexico City"
  "NL|Netherlands|Amsterdam"
  "NO|Norway|Oslo"
  "PL|Poland|Warsaw"
  "RO|Romania|Bucharest"
  "SG|Singapore|Singapore"
  "CH|Switzerland|Zurich"
  "US|United States|New York"
)

: > "$DEPLOY_DIR/locations.tsv"
: > "$DEPLOY_DIR/endpoints.tsv"
: > "$DEPLOY_DIR/servers.tsv"

idx=0
for entry in "${LOCATIONS[@]}"; do
  IFS='|' read -r code country city <<<"$entry"
  slug="$(printf '%s' "$country" | tr '[:upper:]' '[:lower:]' | tr ' ' '-')"
  name="vpn-$slug"
  subnet="10.8.$idx.0/24"

  client_priv="$(wg genkey)"
  client_pub="$(printf '%s' "$client_priv" | wg pubkey)"
  server_priv="$(wg genkey)"
  server_pub="$(printf '%s' "$server_priv" | wg pubkey)"

  cat > "$DEPLOY_DIR/clients/$code.conf" <<EOF
[Interface]
PrivateKey = $client_priv
Address = 10.8.$idx.2/32
DNS = 1.1.1.1, 9.9.9.9

[Peer]
PublicKey = $server_pub
Endpoint = ${code}_ENDPOINT:51820
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
EOF

  mkdir -p "$DEPLOY_DIR/servers/$code"
  cat > "$DEPLOY_DIR/servers/$code/wg0.conf" <<EOF
[Interface]
Address = 10.8.$idx.1/24
ListenPort = 51820
PrivateKey = $server_priv
PostUp = iptables -A FORWARD -i %i -j ACCEPT; iptables -A FORWARD -o %i -j ACCEPT; iptables -t nat -A POSTROUTING -o __IFACE__ -j MASQUERADE
PostDown = iptables -D FORWARD -i %i -j ACCEPT; iptables -D FORWARD -o %i -j ACCEPT; iptables -t nat -D POSTROUTING -o __IFACE__ -j MASQUERADE

[Peer]
# Linux Defender client ($code)
PublicKey = $client_pub
AllowedIPs = 10.8.$idx.2/32
EOF

  install -m755 "$ROOT/scripts/vpn/server-install.sh" \
    "$DEPLOY_DIR/servers/$code/install.sh"
  cat > "$DEPLOY_DIR/servers/$code/README.txt" <<EOF
WireGuard server bundle — $country ($city)

1. Copy this whole folder to the server (VPS, router, Raspberry Pi…).
2. On the server, run:

       sudo ./install.sh

3. The script prints the server public IP. Put it in
   $DEPLOY_DIR/endpoints.tsv as:

       $code|<server-public-ip>

4. Then, on this computer, run:

       $ROOT/scripts/vpn/finalize-deployment.sh

   This imports clients/$code.conf into NetworkManager and assigns it to
   the "$country" location in Linux Defender.

Cloud firewall: allow inbound UDP/51820 to the server. The install script
opens ufw when it is active, but cloud security groups must be changed in
the provider console.
EOF

  printf '%s|%s|%s|%s|%s\n' "$code" "$country" "$city" "$subnet" "$name" \
    >> "$DEPLOY_DIR/locations.tsv"
  printf '%s|\n' "$code" >> "$DEPLOY_DIR/endpoints.tsv"
  printf '%s|\n' "$code" >> "$DEPLOY_DIR/servers.tsv"

  idx=$((idx + 1))
done

cat > "$DEPLOY_DIR/README.txt" <<EOF
Linux Defender — self-hosted WireGuard deployment
=================================================

Generated: $(date '+%Y-%m-%d %H:%M:%S')
Directory:  $DEPLOY_DIR

This folder contains private keys. Keep it readable by your user only.

Contents
--------
clients/CA.conf … clients/US.conf   client profiles (one per location)
servers/CA/ … servers/US/           server bundles (wg0.conf + install.sh)
endpoints.tsv                       location code → server public IP
servers.tsv                         location code → SSH target (optional)
locations.tsv                       catalog and generated connection names

Recommended flow
----------------
1. Create one small server per location (any VPS, router or Raspberry Pi).
2. Option A — automatic deployment over SSH:

       # Fill servers.tsv, for example:
       #   CA|root@203.0.113.10
       #   JP|ubuntu@198.51.100.20
       $ROOT/scripts/vpn/deploy-remotes.sh

   Option B — manual deployment:
       scp -r servers/CA root@<server>:/tmp/ld-vpn-CA
       ssh root@<server> 'sudo /tmp/ld-vpn-CA/install.sh'
       # Then fill endpoints.tsv with the printed public IP.

3. Import, assign and (optionally) test all locations:

       $ROOT/scripts/vpn/finalize-deployment.sh --test

The Linux Defender VPN page will then show one profile per configured
location. Locations without an endpoint remain “Not configured”.

Security notes
--------------
- Every server bundle has its own keypair and a single client peer.
- The client private keys are in clients/*.conf; the server private keys
  are in servers/*/wg0.conf. Do not commit this directory.
- The generated server config routes IPv4 only. IPv6 is not tunnelled.
- Allow UDP/51820 in the provider firewall/security group.
EOF

chmod -R go-rwx "$DEPLOY_DIR"
find "$DEPLOY_DIR" -type d -exec chmod 700 {} +
chmod 600 "$DEPLOY_DIR"/*.tsv "$DEPLOY_DIR"/clients/*.conf \
  "$DEPLOY_DIR"/servers/*/wg0.conf
chmod 700 "$DEPLOY_DIR"/clients "$DEPLOY_DIR"/servers \
  "$DEPLOY_DIR"/servers/* 2>/dev/null || true
chmod 755 "$DEPLOY_DIR"/servers/*/install.sh

echo "Generated 10 WireGuard locations in:"
echo "  $DEPLOY_DIR"
echo
echo "Next steps:"
echo "  1. Deploy servers/CA … servers/US to your own servers."
echo "  2. Fill $DEPLOY_DIR/endpoints.tsv (or servers.tsv + deploy-remotes.sh)."
echo "  3. Run: $ROOT/scripts/vpn/finalize-deployment.sh --test"
echo
echo "No VPN server is included: a tunnel only works once each endpoint"
echo "points to a machine you control."
