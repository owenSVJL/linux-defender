#!/usr/bin/env bash
# Creates the standard EICAR antivirus test file. It is harmless but every
# real antivirus flags it, making it ideal to verify detection and quarantine.
set -euo pipefail

out="${1:-$PWD/eicar-test.txt}"
printf '%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > "$out"
echo "EICAR test file written to: $out"
echo "Scan it with: linux-defender --scan \"$out\" --json"
