#!/usr/bin/env bash
# Turn generated WireGuard bundles into ready-to-use Linux Defender profiles.
#
# For each location present in endpoints.tsv this script:
#   1. writes the real endpoint into a temporary client profile,
#   2. imports it into NetworkManager (name: vpn-<country>),
#   3. assigns it to the matching base location,
#   4. stores the resolved profile back in clients/<CODE>.conf,
#   5. optionally connects, checks the tunnel, and disconnects (--test).
#
# Fill endpoints.tsv first, either with:
#
#     CA|203.0.113.10
#     JP|198.51.100.20:51820
#
# or automatically with scripts/vpn/deploy-remotes.sh.
#
# Options:
#   --test              connect each location briefly and verify the tunnel
#   --force             delete and re-import profiles that already exist
#   --only CODE[,CODE]  configure only the selected locations
#   --help
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

if [ -n "${LDEF_VPN_DEPLOY_DIR:-}" ]; then
  DEPLOY_DIR="$LDEF_VPN_DEPLOY_DIR"
elif [ -n "${LDEF_HOME:-}" ]; then
  DEPLOY_DIR="$LDEF_HOME/config/vpn-deploy"
else
  DEPLOY_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/linux-defender/vpn-deploy"
fi

TEST=0
FORCE=0
ONLY=""
while [ $# -gt 0 ]; do
  case "$1" in
    --test) TEST=1; shift ;;
    --force) FORCE=1; shift ;;
    --only)
      [ $# -ge 2 ] || { echo "error: --only needs a value" >&2; exit 2; }
      ONLY="${ONLY:+$ONLY,}${2// /}"
      shift 2
      ;;
    --only=*) ONLY="${ONLY:+$ONLY,}${1#*=}"; shift ;;
    -h|--help)
      sed -n '2,22p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

ENDPOINTS="$DEPLOY_DIR/endpoints.tsv"
LOCATIONS="$DEPLOY_DIR/locations.tsv"

if [ ! -f "$ENDPOINTS" ]; then
  echo "error: $ENDPOINTS not found." >&2
  echo "Run scripts/vpn/generate-deployment.sh first." >&2
  exit 1
fi
if [ ! -f "$LOCATIONS" ]; then
  echo "error: $LOCATIONS not found; regenerate the deployment." >&2
  exit 1
fi
if ! command -v nmcli >/dev/null 2>&1; then
  echo "error: NetworkManager (nmcli) is required." >&2
  exit 1
fi

if [ -x "$ROOT/target/release/linux-defender" ]; then
  BIN="$ROOT/target/release/linux-defender"
elif [ -x "$ROOT/target/debug/linux-defender" ]; then
  BIN="$ROOT/target/debug/linux-defender"
elif command -v linux-defender >/dev/null 2>&1; then
  BIN="$(command -v linux-defender)"
else
  echo "error: linux-defender binary not found; run cargo build --release." >&2
  exit 1
fi

trim() {
  local s="$1"
  s="${s#"${s%%[![:space:]]*}"}"
  s="${s%"${s##*[![:space:]]}"}"
  printf '%s' "$s"
}

selected() {
  [ -z "$ONLY" ] && return 0
  case ",$ONLY," in
    *",$1,"*) return 0 ;;
    *) return 1 ;;
  esac
}

declare -A NAME=() SUBNET=() COUNTRY=()
while IFS='|' read -r code country city subnet name _rest; do
  code="$(trim "${code:-}")"
  [ -z "$code" ] && continue
  [[ "$code" == \#* ]] && continue
  country="$(trim "${country:-}")"
  subnet="$(trim "${subnet:-}")"
  name="$(trim "${name:-}")"
  if [ -z "$name" ]; then
    name="vpn-$(printf '%s' "$country" | tr '[:upper:]' '[:lower:]' | tr ' ' '-')"
  fi
  NAME["$code"]="$name"
  SUBNET["$code"]="$subnet"
  COUNTRY["$code"]="$country"
done < "$LOCATIONS"

TMPDIR="$(mktemp -d "${TMPDIR:-/tmp}/ld-vpn-finalize.XXXXXX")"
cleanup() { rm -rf "$TMPDIR"; }
trap cleanup EXIT

parse_endpoint() {
  # Sets EP_HOST and EP_PORT from a raw endpoints.tsv value.
  local raw
  raw="$(trim "$1")"
  EP_HOST=""
  EP_PORT=51820

  if [[ "$raw" =~ ^\[([^]]+)\]((:([0-9]+))?)$ ]]; then
    EP_HOST="[${BASH_REMATCH[1]}]"
    [ -n "${BASH_REMATCH[4]:-}" ] && EP_PORT="${BASH_REMATCH[4]}"
  elif [[ "$raw" =~ ^([^:]+):([0-9]+)$ ]]; then
    EP_HOST="${BASH_REMATCH[1]}"
    EP_PORT="${BASH_REMATCH[2]}"
  elif [[ "$raw" == *:* ]]; then
    # Bare IPv6 address, no port.
    EP_HOST="[$raw]"
  else
    EP_HOST="$raw"
  fi

  if ! [[ "$EP_PORT" =~ ^[0-9]+$ ]] || [ "$EP_PORT" -lt 1 ] || [ "$EP_PORT" -gt 65535 ]; then
    EP_HOST=""
    return 1
  fi
  [ -n "$EP_HOST" ]
}

profile_connected() {
  local name="$1"
  nmcli -t -f NAME connection show --active 2>/dev/null | grep -Fxq "$name"
}

disconnect_profile() {
  local name="$1"
  "$BIN" --vpn-disconnect "$name" >/dev/null 2>&1 || \
    nmcli connection down "$name" >/dev/null 2>&1 || true
}

test_profile() {
  local code="$1" name="$2" subnet="${SUBNET[$1]:-}" octet tunnel_ip out hs iface
  [ -n "$subnet" ] && [[ "$subnet" =~ ^10\.8\.([0-9]+)\.0/24$ ]] && octet="${BASH_REMATCH[1]}"
  tunnel_ip="10.8.${octet:-0}.1"

  printf '  testing %s… ' "$name"
  if ! out="$("$BIN" --vpn-connect "$name" 2>&1)"; then
    echo "FAILED"
    echo "    connect error: $out" >&2
    disconnect_profile "$name"
    return 1
  fi

  sleep 3
  local ok=0
  if command -v ping >/dev/null 2>&1; then
    if ping -c 1 -W 4 "$tunnel_ip" >/dev/null 2>&1; then
      ok=1
      echo "OK (ping $tunnel_ip)"
    fi
  fi

  if [ "$ok" -eq 0 ]; then
    iface="$(nmcli -t -f NAME,DEVICE connection show --active 2>/dev/null \
      | awk -F: -v n="$name" '$1==n {print $2; exit}')"
    hs=""
    if [ -n "$iface" ] && command -v wg >/dev/null 2>&1; then
      hs="$(sudo -n wg show "$iface" latest-handshakes 2>/dev/null \
        | awk 'NR==1 {print $2}')"
    fi
    if [ -n "$hs" ] && [ "$hs" -gt 0 ] 2>/dev/null; then
      ok=1
      echo "OK (recent handshake)"
    fi
  fi

  disconnect_profile "$name"

  if [ "$ok" -eq 0 ]; then
    echo "FAILED"
    echo "    No traffic received from $tunnel_ip." >&2
    echo "    Check that the server is up and UDP/51820 is allowed." >&2
    return 1
  fi
  return 0
}

# Testing replaces any active Linux Defender tunnel; refuse rather than
# silently disconnecting a profile the user chose.
if [ "$TEST" -eq 1 ]; then
  active=""
  active_list="$(nmcli -t -f NAME connection show --active 2>/dev/null || true)"
  for candidate in "${NAME[@]}"; do
    if printf '%s\n' "$active_list" | grep -Fxq "$candidate"; then
      active="$candidate"
      break
    fi
  done
  if [ -n "$active" ]; then
    echo "error: $active is currently connected." >&2
    echo "       Disconnect it before running finalize-deployment.sh --test." >&2
    exit 1
  fi
fi

configured=0
skipped=0
failed=0

while IFS= read -r raw || [ -n "$raw" ]; do
  line="$(trim "${raw%%#*}")"
  [ -z "$line" ] && continue
  [[ "$line" == *"|"* ]] || continue

  IFS='|' read -r code endpoint _rest <<<"$line"
  code="$(trim "$code")"
  endpoint="$(trim "${endpoint:-}")"
  [ -z "$code" ] && continue
  selected "$code" || continue

  if [ -z "$endpoint" ]; then
    skipped=$((skipped + 1))
    continue
  fi

  if [ -z "${NAME[$code]:-}" ]; then
    echo "error: unknown location code $code in endpoints.tsv" >&2
    failed=$((failed + 1))
    continue
  fi
  name="${NAME[$code]}"
  source_conf="$DEPLOY_DIR/clients/$code.conf"
  if [ ! -f "$source_conf" ]; then
    echo "error: missing client profile $source_conf" >&2
    failed=$((failed + 1))
    continue
  fi

  if ! parse_endpoint "$endpoint"; then
    echo "error: invalid endpoint for $code: $endpoint" >&2
    failed=$((failed + 1))
    continue
  fi
  host="$EP_HOST"
  port="$EP_PORT"
  resolved="$TMPDIR/$code.conf"
  resolved_ep="$host:$port"

  # Substitute the generated placeholder and any Endpoint line.
  awk -v ep="$resolved_ep" -v placeholder="${code}_ENDPOINT" '
    /^[[:space:]]*Endpoint[[:space:]]*=/ { print "Endpoint = " ep; next }
    { gsub(placeholder, ep); print }
  ' "$source_conf" > "$resolved"
  chmod 600 "$resolved"

  if ! grep -q '^\[Interface\]' "$resolved" || ! grep -q '^PrivateKey' "$resolved"; then
    echo "error: $source_conf is not a valid WireGuard client profile" >&2
    failed=$((failed + 1))
    continue
  fi

  if profile_connected "$name"; then
    disconnect_profile "$name"
  fi

  exists=0
  if nmcli -t -f NAME connection show 2>/dev/null | grep -Fxq "$name"; then
    exists=1
  fi

  if [ "$exists" -eq 1 ] && [ "$FORCE" -ne 1 ]; then
    # Keep the imported profile but make sure the assignment is correct.
    if ! "$BIN" --vpn-assign "$code" --vpn-connection "$name"; then
      echo "error: cannot assign existing profile $name to $code" >&2
      failed=$((failed + 1))
      continue
    fi
    install -m600 "$resolved" "$source_conf"
    echo "• $code: $name already imported (use --force to replace it)"
  else
    if [ "$exists" -eq 1 ]; then
      if ! "$BIN" --vpn-delete "$name"; then
        echo "error: cannot remove the old $name profile" >&2
        failed=$((failed + 1))
        continue
      fi
    fi
    echo "→ $code: importing $name ($resolved_ep)"
    if ! "$BIN" --vpn-import "$resolved" --vpn-location "$code"; then
      echo "error: import failed for $code" >&2
      failed=$((failed + 1))
      continue
    fi
    install -m600 "$resolved" "$source_conf"
  fi

  if [ "$TEST" -eq 1 ]; then
    if ! test_profile "$code" "$name"; then
      failed=$((failed + 1))
      continue
    fi
  fi

  configured=$((configured + 1))
done < "$ENDPOINTS"

echo
echo "Finalize summary: $configured configured, $failed failed, $skipped without endpoint"
if [ "$configured" -eq 0 ] && [ "$failed" -eq 0 ]; then
  echo "Nothing to do: fill $ENDPOINTS with CODE|server-ip first."
fi
if [ "$failed" -eq 0 ] && [ "$configured" -gt 0 ]; then
  echo "Open Linux Defender → VPN (linuxdefender://vpn) to connect."
fi
[ "$failed" -eq 0 ]
