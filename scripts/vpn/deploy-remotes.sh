#!/usr/bin/env bash
# Deploy the generated WireGuard server bundles over SSH.
#
# Fill ~/.config/linux-defender/vpn-deploy/servers.tsv first. One line per
# location, pipe-separated, extra columns are optional:
#
#     CA|root@203.0.113.10
#     JP|ubuntu@198.51.100.20|2222
#     US|root@203.0.113.30||/home/owen/.ssh/id_ed25519
#
#     CODE | user@host | SSH port | private key
#
# The script copies each bundle to /tmp on the server, runs install.sh with
# sudo, reads the public IP printed by the installer and records it in
# endpoints.tsv. Existing endpoint values are replaced only on success.
#
# Options:
#   --only CODE[,CODE…]   deploy only the selected locations
#   --dry-run             print the commands without connecting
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

ONLY=""
DRY_RUN=0
while [ $# -gt 0 ]; do
  case "$1" in
    --only)
      [ $# -ge 2 ] || { echo "error: --only needs a value" >&2; exit 2; }
      ONLY="${ONLY:+$ONLY,}${2// /}"
      shift 2
      ;;
    --only=*) ONLY="${ONLY:+$ONLY,}${1#*=}"; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help)
      sed -n '2,20p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

SERVERS="$DEPLOY_DIR/servers.tsv"
ENDPOINTS="$DEPLOY_DIR/endpoints.tsv"

if [ ! -f "$SERVERS" ]; then
  echo "error: $SERVERS not found." >&2
  echo "Run scripts/vpn/generate-deployment.sh first." >&2
  exit 1
fi

if ! command -v ssh >/dev/null 2>&1 || ! command -v scp >/dev/null 2>&1; then
  echo "error: ssh and scp are required." >&2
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

update_endpoint() {
  local code="$1" ip="$2" line line_code tmp found=0
  [ -f "$ENDPOINTS" ] || : > "$ENDPOINTS"
  tmp="$(mktemp "${ENDPOINTS}.XXXXXX")"
  while IFS= read -r line || [ -n "$line" ]; do
    line_code="${line%%|*}"
    if [[ "$line" == *"|"* ]] && [ "$(trim "$line_code")" = "$code" ]; then
      printf '%s|%s\n' "$code" "$ip"
      found=1
    else
      printf '%s\n' "$line"
    fi
  done < "$ENDPOINTS" > "$tmp"
  if [ "$found" -eq 0 ]; then
    printf '%s|%s\n' "$code" "$ip" >> "$tmp"
  fi
  chmod 600 "$tmp"
  mv "$tmp" "$ENDPOINTS"
}

mkdir -p "$DEPLOY_DIR/logs"
chmod 700 "$DEPLOY_DIR/logs" 2>/dev/null || true

deployed=0
failed=0
skipped=0

while IFS= read -r raw || [ -n "$raw" ]; do
  line="$(trim "${raw%%#*}")"
  [ -z "$line" ] && continue
  [[ "$line" == *"|"* ]] || continue

  IFS='|' read -r code target port key _rest <<<"$line"
  code="$(trim "$code")"
  target="$(trim "${target:-}")"
  port="$(trim "${port:-}")"
  key="$(trim "${key:-}")"

  [ -z "$code" ] && continue
  selected "$code" || continue

  if [ -z "$target" ]; then
    skipped=$((skipped + 1))
    continue
  fi

  bundle="$DEPLOY_DIR/servers/$code"
  if [ ! -d "$bundle" ] || [ ! -f "$bundle/wg0.conf" ]; then
    echo "error: server bundle missing for $code ($bundle)" >&2
    failed=$((failed + 1))
    continue
  fi

  remote_dir="/tmp/linux-defender-vpn-$code"
  log="$DEPLOY_DIR/logs/${code}-install.log"

  ssh_opts=(-o StrictHostKeyChecking=accept-new -o ConnectTimeout=15)
  scp_opts=(-o StrictHostKeyChecking=accept-new -o ConnectTimeout=15)
  if [ -n "$port" ]; then
    ssh_opts+=(-p "$port")
    scp_opts+=(-P "$port")
  fi
  if [ -n "$key" ]; then
    ssh_opts+=(-i "$key")
    scp_opts+=(-i "$key")
  fi

  echo "→ $code: deploying to $target${port:+ (port $port)}"
  if [ "$DRY_RUN" -eq 1 ]; then
    printf '  ssh %s %s "rm -rf %s && mkdir -p %s"\n' "${ssh_opts[*]}" "$target" "$remote_dir" "$remote_dir"
    printf '  scp %s -r %s/. %s:%s/\n' "${scp_opts[*]}" "$bundle" "$target" "$remote_dir"
    printf '  ssh %s -tt %s "sudo %s/install.sh"\n' "${ssh_opts[*]}" "$target" "$remote_dir"
    deployed=$((deployed + 1))
    continue
  fi

  if ! ssh "${ssh_opts[@]}" "$target" \
      "rm -rf '$remote_dir' && mkdir -p '$remote_dir' && chmod 700 '$remote_dir'"; then
    echo "error: cannot prepare $remote_dir on $target" >&2
    failed=$((failed + 1))
    continue
  fi

  if ! scp "${scp_opts[@]}" -r "$bundle/." "$target:$remote_dir/"; then
    echo "error: cannot copy the $code bundle to $target" >&2
    ssh "${ssh_opts[@]}" "$target" "rm -rf '$remote_dir'" >/dev/null 2>&1 || true
    failed=$((failed + 1))
    continue
  fi

  # -tt allocates a TTY so sudo can ask for a password when the remote user
  # does not have NOPASSWD. Output is kept in logs/ for later inspection.
  install_ok=0
  if ssh "${ssh_opts[@]}" -tt "$target" "sudo '$remote_dir/install.sh'" 2>&1 \
      | tee "$log"; then
    install_ok=1
  fi
  # The server key is now in /etc/wireguard/wg0.conf; do not leave a copy
  # of the bundle in /tmp on the remote machine.
  ssh "${ssh_opts[@]}" "$target" "rm -rf '$remote_dir'" >/dev/null 2>&1 || true

  if [ "$install_ok" -ne 1 ]; then
    echo "error: install.sh failed on $target (see $log)" >&2
    failed=$((failed + 1))
    continue
  fi

  ip="$(tr -d '\r' < "$log" \
    | sed -n 's/^Public IP:[[:space:]]*//p' \
    | tail -n1 | tr -d '[:space:]')"
  if [ -z "$ip" ] || [ "$ip" = "unknown" ]; then
    echo "error: installer on $target did not report a public IP." >&2
    echo "       Set it manually in $ENDPOINTS as: $code|<ip>" >&2
    failed=$((failed + 1))
    continue
  fi

  update_endpoint "$code" "$ip"
  echo "  endpoint recorded: $code|$ip"
  deployed=$((deployed + 1))
done < "$SERVERS"

echo
if [ "$DRY_RUN" -eq 1 ]; then
  echo "Deployment summary: $deployed planned, $failed failed, $skipped without target"
else
  echo "Deployment summary: $deployed deployed, $failed failed, $skipped without target"
fi
echo "Endpoints: $ENDPOINTS"
if [ "$deployed" -gt 0 ] && [ "$DRY_RUN" -eq 0 ]; then
  echo "Next: $ROOT/scripts/vpn/finalize-deployment.sh --test"
fi
[ "$failed" -eq 0 ]
