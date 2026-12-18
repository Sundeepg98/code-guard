#!/bin/bash
# Install code-guard for this user: run its self-test on this folder, copy the guard to ~/.claude/code-guard
# (each file staged, then renamed into place; a copy of every file it replaces is kept first, in a dated
# folder inside the guard folder that the output names), then add its hooks to ~/.claude/settings.json (a
# timestamped backup of that file is written first). The hook commands are made here from settings.snippet.json,
# with the guard folder, the root folder and the perl filled in: /usr/bin/perl, or else the first perl on PATH,
# found when this runs and written into the hook commands by its absolute path.
# Usage: bash install.sh [--settings FILE] [--dest DIR] [--root DIR] [--dry-run]
#   --settings FILE  the settings file that gets the hooks (default ~/.claude/settings.json)
#   --dest DIR       the guard folder (default ~/.claude/code-guard)
#   --root DIR       the folder the guard acts in: sessions that start under it (default ~/Code)
#   --dry-run        print the merged settings and write none of it; the guard files are still copied
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
settings="$HOME/.claude/settings.json"; dest="$HOME/.claude/code-guard"; root="$HOME/Code"; dry=""
while [ $# -gt 0 ]; do
  case "$1" in
    --settings) settings="$2"; shift 2 ;;
    --dest) dest="$2"; shift 2 ;;
    --root) root="$2"; shift 2 ;;
    --dry-run) dry="--dry-run"; shift ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
files="code-guard.pl code-guard-main.pl settings.snippet.json merge-settings.py selftest.pl install.sh uninstall.sh README.md INSTALL.md CLAUDE.example.md"
for f in $files; do [ -f "$here/$f" ] || { echo "missing $here/$f" >&2; exit 1; }; done
# The perl the hooks run: /usr/bin/perl, or else the first perl on PATH. The compile check and the self-test below run with it too
perl=/usr/bin/perl
[ -x "$perl" ] || perl="$(command -v perl || true)"
case "$perl" in
  /*) ;;
  *) echo "no perl to run the guard: /usr/bin/perl is not there and there is no perl on PATH; nothing was copied to $dest and $settings was not changed" >&2; exit 1 ;;
esac
# First the hooks are merged into the settings file in memory, writing nothing: the hook commands are made and checked (the folders, and every
# option in them a name code-guard knows) and the settings file is read (with or without a UTF-8 byte-order mark), so that a problem with
# either stops the install before anything is compiled, tested or copied
python3 -I "$here/merge-settings.py" install "$settings" "$here/settings.snippet.json" "$dest" --root "$root" --perl "$perl" --dry-run >/dev/null || { echo "nothing was copied to $dest and $settings was not changed (see above)" >&2; exit 1; }
for f in code-guard.pl code-guard-main.pl selftest.pl; do
  "$perl" -c "$here/$f" >/dev/null 2>&1 || { echo "$f does not compile with $perl" >&2; exit 1; }
done
"$perl" "$here/selftest.pl" "$here" || { echo "self-test failed; nothing was copied to $dest and $settings was not changed" >&2; exit 1; }
mkdir -p "$dest/state"; chmod 700 "$dest" "$dest/state"
if [ "$here" != "$(cd "$dest" && pwd)" ]; then
  stage="$(mktemp -d "$dest/.stage.XXXXXX")"; trap 'rm -rf "$stage"' EXIT
  for f in $files; do cp "$here/$f" "$stage/$f"; done
  # Before anything is replaced, keep a copy of every file that is about to be: backup-before-install-YYYYmmdd-HHMMSS
  # in the guard folder (a -2, -3 ... suffix when that name is taken). A first install replaces nothing and makes no folder.
  old=""; n=0
  for f in $files; do if [ -f "$dest/$f" ]; then old="$old $f"; n=$((n + 1)); fi; done
  if [ "$n" -gt 0 ]; then
    stamp="$(date +%Y%m%d-%H%M%S)"; keep="$dest/backup-before-install-$stamp"; k=1
    until mkdir "$keep" 2>/dev/null; do
      k=$((k + 1)); [ "$k" -le 100 ] || { echo "could not make a backup folder in $dest; nothing was replaced" >&2; exit 1; }
      keep="$dest/backup-before-install-$stamp-$k"
    done
    chmod 700 "$keep"
    for f in $old; do cp -p "$dest/$f" "$keep/$f"; done
    echo "kept a copy of the $n files it replaces in $keep (to go back: cp -p \"$keep\"/* \"$dest\"/ from a terminal, then restart sessions)"
  fi
  for f in $files; do mv -f "$stage/$f" "$dest/$f"; done
fi
python3 -I "$dest/merge-settings.py" install "$settings" "$dest/settings.snippet.json" "$dest" --root "$root" --perl "$perl" $dry
[ -n "$dry" ] || echo "code-guard is installed in $dest. Claude Code watches settings.json, so running sessions under $root, including this one, may start using the hooks at once; a new session certainly does (check with /hooks)."
