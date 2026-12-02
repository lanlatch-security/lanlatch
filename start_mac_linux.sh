#!/usr/bin/env bash
set -e
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
echo "=================================================="
echo "  LanLatch - Network Intrusion Detector & Blocker"
echo "=================================================="
if ! command -v python3 >/dev/null 2>&1; then
  echo "Python 3 is required. Install Python 3 and re-run."
  exit 1
fi
if [ "$(id -u)" -ne 0 ]; then
  echo "Note: Running without sudo. Starting in safe --dry-run mode (alerts only)."
  echo "Run 'sudo ./start_mac_linux.sh' to enable active OS firewall blocking."
  exec python3 "$SCRIPT_DIR/agent/lanlatch_agent.py" --port 8765 --dry-run
else
  exec python3 "$SCRIPT_DIR/agent/lanlatch_agent.py" --port 8765
fi
