#!/usr/bin/env bash
# Run a PowerShell script inside the FORSe Windows lab VM (Proxmox 9310, 10.10.10.187).
# Usage: ps.sh '<powershell script>'   or   ps.sh -f file.ps1
set -euo pipefail
VM=${FORSE_LAB_HOST:-forse-lab}
PW=${FORSE_LAB_PW:-user}
if [[ "${1:-}" == "-f" ]]; then
  script=$(cat "$2")
else
  script=$1
fi
b64=$(python3 - "$script" <<'EOF'
import base64, sys
pre = "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; $ProgressPreference='SilentlyContinue'; $ErrorActionPreference='Continue'; " + sys.argv[1]
print(base64.b64encode(pre.encode('utf-16le')).decode())
EOF
)
exec sshpass -p "$PW" ssh -o StrictHostKeyChecking=no -o ConnectTimeout=20 "$VM" \
  "powershell -NoProfile -NonInteractive -EncodedCommand $b64"
