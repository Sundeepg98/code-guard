#!/bin/bash
# Install code-guard for this user: run its self-test on this folder, copy the guard to ~/.claude/code-guard
# (each file staged, then renamed into place; a copy of every file it replaces is kept first, in a dated
# folder inside the guard folder that the output names), then add its hooks to ~/.claude/settings.json, or to the
# settings.json of CLAUDE_CONFIG_DIR when that is set (a timestamped backup of that file is written first).
# The hook commands are made here from settings.snippet.json,
# with the guard folder, the root folder and the perl filled in: /usr/bin/perl, or else the first perl on PATH,
# found when this runs and written into the hook commands by its absolute path. On Windows it runs in Git Bash, as the
# hooks do: ~ is %USERPROFILE%, and the hook commands are written for Git Bash with the root as Claude Code sends it.
# Usage: bash install.sh [--settings FILE] [--dest DIR] [--root DIR] [--dry-run]
#   --settings FILE  the settings file that gets the hooks (default $CLAUDE_CONFIG_DIR/settings.json when CLAUDE_CONFIG_DIR is set, else ~/.claude/settings.json)
#   --dest DIR       the guard folder (default ~/.claude/code-guard)
#   --root DIR       the folder the guard acts in: sessions that start under it (default ~/Code)
#   --dry-run        print the merged settings and write none of it; the guard files are still copied
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
# On Windows (Git Bash, or another bash for Windows) Claude Code's ~ is %USERPROFILE%: its settings are %USERPROFILE%\.claude\settings.json
win=""; sys=linux; case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) win=1; sys=windows ;; Darwin) sys=darwin ;; esac
# Claude Code on Windows runs the hook commands in Git Bash, the bash of Git for Windows, and in PowerShell when it finds none. There these
# commands fail, and a pre-tool hook that fails blocks its call: every tool call the guard gates would be blocked. So on Windows install only
# when there is a Git Bash where Claude Code looks for one: CLAUDE_CODE_GIT_BASH_PATH first, when it is an absolute path to a file named bash.exe,
# sh.exe, bash or sh that is there (Claude Code ignores it otherwise and looks on); then bin\bash.exe one folder above a git.exe in a folder on
# the PATH (the Git for Windows installer puts its cmd folder there, and Git Bash shows that folder as /cmd); then C:\Program Files\Git\bin\bash.exe
# and C:\Program Files (x86)\Git\bin\bash.exe. Each is tried in its Windows form, as Claude Code reads it: in Git Bash /bin is Git's usr\bin
if [ -n "$win" ]; then
  wform() { cygpath -m "$1" 2>/dev/null || printf '%s\n' "$1"; }
  gbash=""; gb="${CLAUDE_CODE_GIT_BASH_PATH:-}"; gbn="${gb//\\//}"
  case "$gbn" in
    [A-Za-z]:/*|/*) case "$(printf '%s' "${gbn##*/}" | tr A-Z a-z)" in bash.exe|sh.exe|bash|sh) if [ -f "$(wform "$gbn")" ]; then gbash="$gb"; fi ;; esac ;;
  esac
  if [ -z "$gbash" ]; then
    IFS=: read -r -a pdirs <<< "$PATH"
    for d in ${pdirs[@]+"${pdirs[@]}"}; do
      case "$d" in /*) ;; *) continue ;; esac   # a folder named from where install.sh runs is not one Claude Code looks in
      [ -f "$d/git.exe" ] || continue
      wd="$(wform "$d")"; wd="${wd%/}"
      if [ -f "${wd%/*}/bin/bash.exe" ]; then gbash="${wd%/*}/bin/bash.exe"; break; fi
    done
  fi
  if [ -z "$gbash" ]; then
    for w in 'C:/Program Files/Git/bin/bash.exe' 'C:/Program Files (x86)/Git/bin/bash.exe'; do
      if [ -f "$w" ]; then gbash="$w"; break; fi
    done
  fi
  [ -n "$gbash" ] || { echo "code-guard needs Git for Windows on Windows: Claude Code runs the hook commands in its Git Bash, and without it in PowerShell, where they fail, and a pre-tool hook that fails blocks its call, so every tool call the guard gates would be blocked. There is no Git Bash where Claude Code looks for one: CLAUDE_CODE_GIT_BASH_PATH (an absolute path to bash.exe), bin\\bash.exe one folder above a git.exe on the PATH, C:\\Program Files\\Git and C:\\Program Files (x86)\\Git. Install Git for Windows (its installer puts git on the PATH), or set CLAUDE_CODE_GIT_BASH_PATH to the full path of its bash.exe. Nothing was copied and no settings file was changed." >&2; exit 1; }
  echo "Git Bash: $gbash (where Claude Code looks for it; it runs the hook commands in it)"
fi
home="$HOME"; if [ -n "$win" ] && [ -n "${USERPROFILE:-}" ]; then home="$(cygpath -u "$USERPROFILE")"; fi
# CLAUDE_CONFIG_DIR, when it is set, is the folder Claude Code reads its settings from instead of ~/.claude: the hooks go into its settings.json
cfg="${CLAUDE_CONFIG_DIR:-}"; if [ -n "$cfg" ] && [ -n "$win" ]; then cfg="$(cygpath -u "$cfg")"; fi
settings="${cfg:-$home/.claude}/settings.json"; dest="$home/.claude/code-guard"; root="$home/Code"; dry=""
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
# The settings file's folder must be there: CLAUDE_CONFIG_DIR naming a folder that does not exist (a typo, or a folder not made yet), or --settings
# naming a file in one, stops the install here, before anything is copied. ~/.claude is the one exception: it is made below when it is missing
sdir="$(dirname "$settings")"
if [ ! -d "$sdir" ] && [ "$sdir" != "$home/.claude" ]; then
  if [ -n "$cfg" ] && [ "$settings" = "$cfg/settings.json" ]; then
    echo "CLAUDE_CONFIG_DIR is $cfg, a folder that does not exist (Claude Code reads its settings from that folder while CLAUDE_CONFIG_DIR is set): correct or unset it, make that folder, or name the settings file with --settings; nothing was copied to $dest and no settings file was changed" >&2
  else
    echo "the folder of the settings file $settings, $sdir, does not exist; nothing was copied to $dest and no settings file was changed" >&2
  fi
  exit 1
fi
# The perl the hooks run: /usr/bin/perl, or else the first perl on PATH. The compile check and the self-test below run with it too
perl=/usr/bin/perl
[ -x "$perl" ] || perl="$(command -v perl || true)"
case "$perl" in
  /*) ;;
  *) echo "no perl to run the guard: /usr/bin/perl is not there and there is no perl on PATH; nothing was copied to $dest and $settings was not changed" >&2; exit 1 ;;
esac
# On Windows the guard needs Git Bash's perl, an msys perl: /usr/bin/perl of Git for Windows, taken first above. A native Windows perl
# (Strawberry Perl, ActiveState: $^O is MSWin32) found on PATH instead reads PATH and paths as Windows writes them, so the guard's lookups of
# its tools (ps and the like) and of paths go wrong under it: it is refused here, by name
if [ -n "$win" ]; then
  pos="$("$perl" -e 'print $^O' 2>/dev/null || true)"; pos="${pos%$'\r'}"
  case "$pos" in
    msys|cygwin) ;;
    *) echo "code-guard on Windows needs the perl of Git Bash, /usr/bin/perl of Git for Windows (an msys perl): $perl is not one (it reports \$^O as '${pos:-nothing}'; a native Windows perl such as Strawberry Perl reads PATH and paths as Windows writes them, and the guard's lookups go wrong under it). Repair or reinstall Git for Windows, which ships /usr/bin/perl, and run install.sh from its Git Bash; nothing was copied to $dest and $settings was not changed" >&2; exit 1 ;;
  esac
fi
# Python for merge-settings.py: python3; on Windows the first of python3, python and the py launcher that runs Python 3
py=(python3)
if [ -n "$win" ]; then
  py=()
  for c in python3 python "py -3"; do
    if $c -c 'import sys; sys.exit(sys.version_info[0] != 3)' >/dev/null 2>&1; then py=($c); break; fi
  done
  [ "${#py[@]}" -gt 0 ] || { echo "no Python 3 to run merge-settings.py (tried python3, python and py -3); nothing was copied to $dest and $settings was not changed" >&2; exit 1; }
fi
# On Windows the Python is a Windows program: it gets each path as C:/x, with Git Bash's own conversion of arguments turned off for it (that
# would also turn --perl /usr/bin/perl into a Windows path, where the hooks need Git Bash's)
topy() { if [ -n "$win" ]; then cygpath -m "$1"; else printf '%s\n' "$1"; fi; }
pyrun() { if [ -n "$win" ]; then MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' "${py[@]}" -I "$@"; else "${py[@]}" -I "$@"; fi; }
# First the hooks are merged into the settings file in memory, writing nothing: the hook commands are made and checked (the folders, and every
# option in them a name code-guard knows) and the settings file is read (with or without a UTF-8 byte-order mark), so that a problem with
# either stops the install before anything is compiled, tested or copied
pyrun "$(topy "$here/merge-settings.py")" install "$(topy "$settings")" "$(topy "$here/settings.snippet.json")" "$(topy "$dest")" --root "$(topy "$root")" --perl "$perl" --dry-run >/dev/null || { echo "nothing was copied to $dest and $settings was not changed (see above)" >&2; exit 1; }
# Then what the copy needs, checked before anything is changed: the guard folder and its state folder are folders, or are not there yet; each file
# the copy replaces is a file (mv would put the new file inside a folder of that name); and the guard folder, or when it is not there yet the
# nearest folder above it, takes new files (they are staged in it and renamed into place). The settings file was checked by the dry run above
above() { local p="$1"; while [ ! -e "$p" ] && [ ! -L "$p" ]; do case "$p" in */*) p="${p%/*}"; p="${p:-/}" ;; *) p=. ;; esac; done; printf '%s\n' "$p"; }
bad=""
for d in "$dest" "$dest/state"; do if { [ -e "$d" ] || [ -L "$d" ]; } && [ ! -d "$d" ]; then bad="$d is there and is not a folder"; break; fi; done
if [ -z "$bad" ] && [ -d "$dest" ]; then
  for f in $files; do if [ -e "$dest/$f" ] && [ ! -f "$dest/$f" ]; then bad="$dest/$f is there and is not a file"; break; fi; done
fi
gw="$(above "$dest")"
if [ -z "$bad" ] && { [ ! -d "$gw" ] || [ ! -w "$gw" ] || [ ! -x "$gw" ]; }; then bad="no new file can be made in $gw"; fi
[ -z "$bad" ] || { echo "$bad, so the guard can't be copied to $dest; nothing was copied and $settings was not changed" >&2; exit 1; }
for f in code-guard.pl code-guard-main.pl selftest.pl; do
  "$perl" -c "$here/$f" >/dev/null 2>&1 || { echo "$f does not compile with $perl" >&2; exit 1; }
done
# The self-test gates the install: it must exit 0, and its last line (N passed, M failed, K skipped) must show no failed check. K must be the number of
# its skip lines ("skip NAME: WHY [CLASS, N checks]"), each skip must be of a class that is by design on this system, and N must reach the passed
# checks INSTALL.md gives under "Check it" less the checks of the skipped sections: a skipped check never counts as passed. By design (selftest.pl,
# skip_section): on every system no symbolic links (symlinks), a file mode that is not enforced (root) and no git (no-git); on macOS and Linux the
# sections about Windows (windows-only); on Windows a write that goes through under ulimit -f 0 (full-disk); on macOS and Windows no /proc (no-proc)
case "$sys" in
  windows) design="symlinks root no-git full-disk no-proc" ;;
  darwin) design="symlinks root no-git windows-only no-proc" ;;
  *) design="symlinks root no-git windows-only" ;;
esac
want="$(sed -n 's/^The last line should read "\([0-9][0-9]*\) passed, 0 failed.*/\1/p' "$here/INSTALL.md" | head -n 1 || true)"
[ -n "$want" ] || { echo "INSTALL.md gives no count of passed checks (The last line should read ...); nothing was copied to $dest and $settings was not changed" >&2; exit 1; }
tlog="$(mktemp "${TMPDIR:-/tmp}/code-guard-selftest.XXXXXX")"; trap 'rm -f "$tlog"' EXIT
"$perl" "$here/selftest.pl" "$here" | tee "$tlog" || { rm -f "$tlog"; echo "self-test failed; nothing was copied to $dest and $settings was not changed" >&2; exit 1; }
last="$(grep -v '^[[:space:]]*$' "$tlog" | tail -n 1 | tr -d '\r' || true)"
passed="$(printf '%s\n' "$last" | sed -n 's/^\([0-9][0-9]*\) passed, \([0-9][0-9]*\) failed.*/\1/p')"
failed="$(printf '%s\n' "$last" | sed -n 's/^\([0-9][0-9]*\) passed, \([0-9][0-9]*\) failed.*/\2/p')"
nskip="$(printf '%s\n' "$last" | sed -n 's/^[0-9][0-9]* passed, [0-9][0-9]* failed, \([0-9][0-9]*\) skipped$/\1/p')"
less=0; nlines=0; other=""
while IFS= read -r line; do
  line="${line%$'\r'}"; nlines=$((nlines + 1))
  cls="$(printf '%s\n' "$line" | sed -n 's/^skip .* \[\([a-z-]*\), \([0-9]\{1,6\}\) checks\{0,1\}\]$/\1/p')"
  num="$(printf '%s\n' "$line" | sed -n 's/^skip .* \[\([a-z-]*\), \([0-9]\{1,6\}\) checks\{0,1\}\]$/\2/p')"
  case " $design " in *" ${cls:-none} "*) less=$((less + 10#$num)) ;; *) other="${other:+$other; }$line" ;; esac
done < <(grep '^skip ' "$tlog" || true)
rm -f "$tlog"
need=$((want - less)); why=""
if [ -z "$passed" ]; then why="its last line gives no count of passed and failed checks"
elif [ "$failed" != 0 ]; then why="$failed of its checks failed"
elif [ -n "$other" ]; then why="it skipped a section for a reason that is not by design on this system ($sys): $other"
elif [ "${nskip:-0}" != "$nlines" ]; then why="its last line counts ${nskip:-0} skipped sections, and it printed $nlines skip lines"
elif [ "$passed" -lt "$need" ]; then why="$passed checks passed, and an install needs $need: the $want INSTALL.md gives under Check it, less the $less checks of the sections skipped by design here"
fi
[ -z "$why" ] || { echo "self-test failed: $why. Its last line reads \"${last:-nothing}\"; nothing was copied to $dest and $settings was not changed" >&2; exit 1; }
mkdir -p "$dest/state"; chmod 700 "$dest" "$dest/state"; [ -d "$sdir" ] || mkdir -p "$sdir"   # ~/.claude, the one settings folder made when it is missing
if ! [ "$here" -ef "$dest" ]; then   # the same folder under any spelling of its path (a link, other letter case) is not copied onto itself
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
pyrun "$(topy "$dest/merge-settings.py")" install "$(topy "$settings")" "$(topy "$dest/settings.snippet.json")" "$(topy "$dest")" --root "$(topy "$root")" --perl "$perl" $dry
[ -n "$dry" ] || echo "code-guard is installed in $dest. Claude Code watches settings.json, so running sessions under $root, including this one, may start using the hooks at once; a new session certainly does (check with /hooks)."
