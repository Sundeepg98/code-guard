#!/bin/bash
# Remove the code-guard hooks from ~/.claude/settings.json (a timestamped backup is written first).
# If ~/.claude/code-guard is already gone, use the one-line command in INSTALL.md ("Turn it off") instead.
# The guard folder (scripts, ledgers, saved outputs, logs) stays unless you pass --purge.
# Usage: bash uninstall.sh [--settings FILE] [--dest DIR] [--purge] [--dry-run]
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
settings="$HOME/.claude/settings.json"; dest="$HOME/.claude/code-guard"; purge=0; dry=""
while [ $# -gt 0 ]; do
  case "$1" in
    --settings) settings="$2"; shift 2 ;;
    --dest) dest="$2"; shift 2 ;;
    --purge) purge=1; shift ;;
    --dry-run) dry="--dry-run"; shift ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
python3 -I "$here/merge-settings.py" uninstall "$settings" $dry
[ -z "$dry" ] || exit 0
if [ "$purge" = 1 ]; then rm -rf "$dest"; echo "removed $dest"; else echo "kept $dest (ledgers and saved outputs); remove it with: rm -rf $dest"; fi