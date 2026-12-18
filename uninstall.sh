#!/bin/bash
# Remove the code-guard hooks from ~/.claude/settings.json, or from the settings.json of CLAUDE_CONFIG_DIR when that is set
# (a timestamped backup is written first).
# If ~/.claude/code-guard is already gone, use the one-line command in INSTALL.md ("Turn it off") instead.
# The guard folder (scripts, ledgers, saved outputs, logs) stays unless you pass --purge, and --purge keeps it too while a
# settings file still runs the guard in it.
# Usage: bash uninstall.sh [--settings FILE] [--dest DIR] [--purge] [--dry-run]
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
# On Windows (Git Bash, or another bash for Windows) Claude Code's ~ is %USERPROFILE%: its settings are %USERPROFILE%\.claude\settings.json
win=""; case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) win=1 ;; esac
home="$HOME"; if [ -n "$win" ] && [ -n "${USERPROFILE:-}" ]; then home="$(cygpath -u "$USERPROFILE")"; fi
# CLAUDE_CONFIG_DIR, when it is set, is the folder Claude Code reads its settings from instead of ~/.claude: the hooks go into its settings.json
cfg="${CLAUDE_CONFIG_DIR:-}"; if [ -n "$cfg" ] && [ -n "$win" ]; then cfg="$(cygpath -u "$cfg")"; fi
settings="${cfg:-$home/.claude}/settings.json"; dest="$home/.claude/code-guard"; purge=0; dry=""
while [ $# -gt 0 ]; do
  case "$1" in
    --settings) settings="$2"; shift 2 ;;
    --dest) dest="$2"; shift 2 ;;
    --purge) purge=1; shift ;;
    --dry-run) dry="--dry-run"; shift ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
# Python for merge-settings.py: python3; on Windows the first of python3, python and the py launcher that runs Python 3
py=(python3)
if [ -n "$win" ]; then
  py=()
  for c in python3 python "py -3"; do
    if $c -c 'import sys; sys.exit(sys.version_info[0] != 3)' >/dev/null 2>&1; then py=($c); break; fi
  done
  [ "${#py[@]}" -gt 0 ] || { echo "no Python 3 to run merge-settings.py (tried python3, python and py -3); $settings was not changed" >&2; exit 1; }
fi
# On Windows the Python is a Windows program: it gets each path as C:/x, with Git Bash's own conversion of arguments turned off for it, as in install.sh
topy() { if [ -n "$win" ]; then cygpath -m "$1"; else printf '%s\n' "$1"; fi; }
pyrun() { if [ -n "$win" ]; then MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' "${py[@]}" -I "$@"; else "${py[@]}" -I "$@"; fi; }
pyrun "$(topy "$here/merge-settings.py")" uninstall "$(topy "$settings")" $dry
[ -z "$dry" ] || exit 0
if [ "$purge" = 1 ]; then
  # Only when no settings file still runs the guard in the folder: the one given, the default one, or one install.sh put hooks
  # into (its settings-files). Without the folder those hooks find no launcher, and the pre-tool ones block every call they gate
  pyrun "$(topy "$here/merge-settings.py")" inuse "$(topy "$dest")" "$(topy "$settings")" "$(topy "${cfg:-$home/.claude}/settings.json")" ||
    { echo "kept $dest: take those hooks out first (bash uninstall.sh --settings FILE), then run uninstall.sh --purge again" >&2; exit 1; }
  rm -rf "$dest"; echo "removed $dest"
else printf 'kept %s (ledgers and saved outputs); remove it with: rm -rf %q\n' "$dest" "$dest"; fi   # %q: the folder as one word, with a space in its path too