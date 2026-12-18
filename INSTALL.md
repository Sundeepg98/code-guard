# code-guard: install, check, turn off

code-guard is a set of Claude Code hooks that enforce the two rule sets of a
CLAUDE.md (CLAUDE.example.md has a generic text): external calls stay minimal, and workflows run one at a time and are not
stopped or resumed against the rules. It also guards Claude Code's settings files and its own
folder, so an agent can't simply switch it off. README.md is the short version; this file is the
reference: what each part checks, what it can't catch, and how to install, check, turn off and roll back.

It acts only in sessions whose working folder (or CLAUDE_PROJECT_DIR) is under the root folder:
~/Code, unless install.sh was given `--root DIR`. Below, ~/Code stands for the root you chose.
Everywhere else it exits at once (about 11 ms).

The folder you install from (the package folder) stays when the installed copy is removed.

## Files

| File | Purpose |
|---|---|
| code-guard.pl | Launcher: scope check, fast path for post hooks, fail-closed wrapper |
| code-guard-main.pl | The rules |
| settings.snippet.json | The hooks block for ~/.claude/settings.json, as a template: the guard folder, the root and the perl that runs the guard are the placeholders `@GUARD_DIR@`, `@ROOT@` and `@PERL@`, filled in when the hooks are installed (with `@KEY@` and `@ROOT_KEY@`, by which the check for a missing launcher compares the session's folder with the root as code-guard compares paths: on macOS in any letter case, on Windows also with `\` or `/` and as `D:`, `/d` or `/cygdrive/d`) (`python3 merge-settings.py render` prints the result). Each entry is a short shell command: it runs the launcher when the launcher is there, and otherwise falls back to a built-in check (see "If the guard breaks") |
| install.sh, uninstall.sh, merge-settings.py | Add or remove the hooks; settings.json is backed up first, and install.sh keeps a copy of every guard file it replaces |
| selftest.pl | 977 synthetic checks (15 for the rule sets, 80 for the known-readers rule, 295 attack and false-positive cases from the break rounds, from the review of a tool_input that is not an object and from the new state files, listed after __DATA__ (69 are from that review: 46 calls whose tool_input is not an object and 23 controls; 19 protect the new state files and an agent's sidecar file: all 19 are denials, the sidecar one an allow that pinned a known limit until the files the guard reads in the projects folder were protected), 5 checks of the logged reason and of the post and stop hooks on such a call, 148 for rule 1's reads of commits, history, files (blobs and raw contents), trees, comparisons, branch heads and git fetch of a commit: a block at a pinned commit SHA, the once-per-repo hint at a branch, tag or HEAD, the hint for an object the clone lacks, and the calls it leaves alone, run against three throwaway git clones (147, and one for a name read that was recorded and then repeated), 97 for the four softer rules (6 for the possible-call notes, 10 for the External calls line, 13 for the repeat hint, 28 for the approval line and the plain go-ahead, 40 for the held approval and for failures inside the new code), and 87 for the audit fixes (5 for the External calls line, 16 for the workflow relaunch hint, 9 for the clone hint, 6 for the in-flight hint, 20 for failures of the guard's own lock, ledger and state, where the waste rules fail open and the gates stay closed, 22 for stopping a workflow after the stop line, 5 for approval asks that survive notifications and empty replies, 2 for MCP and the other tools, 2 for the workflow advisory), and 127 for the review fixes (38 for approvals: a message of yours that voids one, the end of a held approval on a full or read-only disk or under a held lock, a forged agent file, and prompts Claude schedules for itself, with stopping a workflow after one; 2 for the wording of the External calls nudge; 23 for the clone hint with options, the clone report, the relaunch hint for a large summary and the time budget of rule 1; 15 for a skill's shell commands; 16 for the installer rule; 22 for the seven options; 9 for crashes in the classifying code, the nudge marker and the workflow list on a full disk; 2 for the agent id in the log), and 28 for the changes made for sharing (1 for the snippet being a template, 1 for the spellings in a deny message, 5 for the approval words, 11 for an agent's call that carries its own transcript path (subagents/agent-ID.jsonl or a workflow agent's subagents/workflows/RUN/agent-ID.jsonl) or one under another session's folder: 5 for the stale-approval check, 5 for the stop words of a TaskStop and 1 for the check of who wrote a prompt, and 10 for install.sh and merge-settings.py: the copies it keeps, the hook commands it makes, render), and 42 for the fixes of the known limits (14 for the transcript check that fails closed: no transcript, no prompt row in the 5 seconds, a garbled, unreadable or scrolled-out file, rows JSON::PP can't decode, headless rows and a stop request; 7 for a clone from a local path with --bundle-uri; 10 for the files the guard reads in the projects folder and for which files count as run summaries; 11 for the root in messages and the option check), and 25 for the follow-ups of 2026-12-17 (11 for a call that moves to the background, 5 for the branch and clone hints that read origin/BRANCH and say whether the working tree holds the same file, 4 for big folders in the projects folder, 2 for the verdict row in the log, 2 for the stop words after a void prompt record and 1 for the time of the prompt record), and 1 for keeping gi_could in step with guard_input (a sample path is built from each of guard_input's patterns, read from code-guard-main.pl, and gi_could must hold for every folder from the projects folder down to it), and 27 for the scripts listed in external-tools (the list and its errors, the match, the repeat key, the three classes, the possible-call note, the repeat hint and the External calls line, each with a throwaway guard folder given by --guard-dir) with a throwaway root, state and home folder; runs no commands except the local git, mkdir, cp and chmod on those throwaway folders, bash and python3 on a throwaway copy of install.sh and merge-settings.py, stub scripts it writes in its own temp folder to stand in for a failing, a never answering and a recording git, script files for the external-tools checks that it only classifies and never runs, a driver script there that loads the guard with its clean-up slowed down, another that loads it to ask guard_input and gi_could about sample paths, three forked children that each hold a lock file for 9 seconds, copies of the guard with a crash put in, and runs of the hooks under a file size limit of 0 to stand in for a full disk (the 147, and 5 of the follow-ups, are skipped when /usr/bin/git is missing, 9 other checks when it runs as root, and the 13 about install.sh and merge-settings.py when /bin/bash or python3 is missing) and makes no network calls. Run it as `perl selftest.pl DIR` to test the guard files in DIR; without DIR it tests the installed copy |
| INSTALL.md | This file |
| README.md | What code-guard is for, in short: the rules, requirements, install, options, check, turn off, roll back, known limits and platform |
| CLAUDE.example.md | A generic text of the CLAUDE.md rules the guard assumes, and what each does when it is broken |
| external-tools | Not in the package: your own list of scripts to count as external calls, kept in the guard folder (see "Counting your own scripts"); install.sh never replaces it |

Requirements: macOS, Linux, or Windows with Git for Windows (README.md, "Platform"; "Differences by system" below); /usr/bin/perl, or else a perl on PATH when you install (core modules only), /bin/sh, /bin/bash and python3 for install and
uninstall (on Windows, python3, python or `py -3`, whichever runs Python 3), /usr/bin/git, or else a git on PATH, for rule 1's look into a clone and the settings rule's look at what a git command would rewrite, and /bin/ps, or else a ps on PATH, for the workflow rules; Claude Code 2.1.332 or later (`onFailure: "block"` needs 2.1.295;
the PreSkillShellCommand group of the snippet needs 2.1.332: on an older version a skill's shell commands run unguarded, and
2.1.331 opens each session with a warning dialog about the unknown event). To keep an older version from starting, set the
managed setting `requiredMinimumVersion` to "2.1.332". On Windows, Git for
Windows: Claude Code runs the hook commands in its Git Bash, and without it in PowerShell, where they fail and block every call they gate,
so install.sh installs only when there is a Git Bash where Claude Code looks for one, and names it: CLAUDE_CODE_GIT_BASH_PATH (an
absolute path to bash.exe), bin\bash.exe one folder above a git.exe in a folder on the PATH (the Git for Windows installer puts its cmd
folder there; install.sh reads the PATH it runs with), C:\Program Files\Git or C:\Program Files (x86)\Git. The Git Bash install.sh runs in
counts only when it is in one of those places. It looks only when it runs: see "If the guard breaks" for a Git moved or removed later.
On Windows the perl is Git Bash's, /usr/bin/perl of Git for Windows; when that is not there, install.sh takes a perl on PATH only when it is an
msys or cygwin perl, and refuses a native Windows perl (Strawberry Perl, ActiveState: `$^O` is MSWin32), whose PATH and paths the guard does not read.
The hooks run perl without PERL5LIB, PERLLIB, PERL5OPT, PERL_UNICODE and PERLIO: when the environment Claude Code starts
a hook with sets any of them, the launcher runs itself again without them.
A lone surrogate escape (one that is not half of a pair) in the hook input is read as U+FFFD instead of stopping the hook.
The self-test of this version passes on macOS 26.7 (arm64) with Claude Code 2.1.351 installed, perl 5.34.1, python3 3.9.6 and Apple
git 2.50.1 (it does not start Claude Code). Earlier builds of these files were tested live on Claude Code 2.1.337 to 2.1.340, and the unchanged rules also ran live
on 2.1.351, in a session of several hours with no internal error logged. The later changes (those made for sharing, for the known limits and for the follow-ups) were partly tried live on 2.1.351 as well. All of that was on macOS: no live session with the guard installed is recorded on Linux or on Windows. GitHub runs the self-test on macOS, Linux and Windows for every push and pull request (.github/workflows/selftest.yml; a branch named lane/... runs on fewer, as the file says), with the system Perl of each runner: 5.34.1 on macOS, 5.40.1 on Ubuntu and 5.44.0 under Git for Windows; on Linux and on Windows it is the check. The
end of "Check it" lists what ran live and who ran it, and what did not: among others the agent transcript path, the install
backup, the snippet template, most of rule 1's reads and the other ways a background call can end. For those no live result is
recorded, and the self-test is the check.

## Install (once)

From a terminal, in the package folder:

    bash install.sh

The script:
1. reads the settings file and merges the hooks into it in memory, writing nothing, so that a settings file it can't read as
   JSON (a UTF-8 byte-order mark at its start is fine) or a snippet it can't install stops it here with nothing changed. So
   does, named, anything a later step needs that is not there: a settings file it could not write (one set read-only, or one
   in a folder that takes no new file: its backup and the new file are made beside it), a guard folder or state folder that is
   a file, a folder where a guard file goes, and a guard folder, or the folder it is to be made in, that takes no new file (on
   Windows the read-only mark of a file is seen, but not the permissions of a folder). Then it checks that the Perl files
   compile. A settings file in a folder that does not exist stops it before that, naming the folder: CLAUDE_CONFIG_DIR set to
   a folder that is not there (a typo, or one not made yet), or --settings in one. The one folder it makes when it is missing
   is ~/.claude;
2. runs selftest.pl on the folder it is in (about 5 minutes on macOS and Linux, up to 9 on a busy Mac, and 13 to 15 on a GitHub Windows runner, so run it from a terminal), and stops, with nothing copied and settings.json untouched, if any check fails: the self-test must exit 0, and its last line must show 0 failed and at least the passed checks given under "Check it" less the checks of the parts it skipped (a skipped check never counts as passed). A part may be skipped only for a reason that is by design on this system (see "Check it"); any other skip stops the install too;
3. copies everything to ~/.claude/code-guard (mode 0700) and creates ~/.claude/code-guard/state (the guard folder stays
   there when CLAUDE_CONFIG_DIR is set: only the settings file follows that variable, and --dest moves the folder); each file is
   copied into a hidden staging folder inside the guard folder first. Before any file is replaced, a copy of each one that is
   about to be goes into ~/.claude/code-guard/backup-before-install-YYYYmmdd-HHMMSS (with -2, -3 and so on when that
   name is taken; mode 0700); the output names that folder, and a first install replaces nothing and makes none. Then each file is
   renamed into place, so no file is ever half written;
4. makes the hook commands from settings.snippet.json, with the guard folder, the root and the perl filled in, each in single
   quotes (letters A-Z and a-z, digits, spaces and . _ - + , ( ) @ ~ / only, symbolic links resolved; anything else, such as a
   quote, $ or a letter outside A-Z, is refused and named). The perl is /usr/bin/perl, or else the first perl on
   PATH, found when install.sh starts (it is also the perl that compiles the files in step 1 and runs the self-test in step 2).
   It then backs up the settings file (~/.claude/settings.json, or $CLAUDE_CONFIG_DIR/settings.json when CLAUDE_CONFIG_DIR is set;
   uninstall.sh takes the same default) as
   settings.json.code-guard-backup-YYYYmmdd-HHMMSS (with -1, -2 and so on when that name is taken), removes any older
   code-guard hooks, and appends the hook groups. Everything else in the file is kept. If
   settings.json is a symlink, the file it points to is changed and the link stays. It notes the settings file in
   ~/.claude/code-guard/settings-files, which uninstall.sh --purge reads.

What it can't undo. The checks in step 1 show how things are when install.sh starts; a disk that fills, a file set
read-only or held open by another program meanwhile, or a run that is stopped (Ctrl-C, a closed terminal, a power cut) can
still stop it later. Stopped while the files are renamed into place (step 3), the guard folder holds some new files and some
old ones: the old ones are in the backup-before-install folder the output named (a first install has none). Stopped at the
settings write (step 4) by a write that fails or by Ctrl-C, the settings file is as it was and the backup and temporary file
of that write are taken away, but the guard files are already the new ones; a closed terminal or a power cut there can leave
that backup and a settings.json.code-guard-tmp-N file, with the settings file whole, old or new. Either way, run install.sh
again. A ~/.claude or guard folder made for the install stays, and no backup is ever removed: the
backup-before-install folders in the guard folder and the settings.json.code-guard-backup files beside the settings file.

macOS and Linux take the steps above as they are, from any terminal; ~ is your home folder there.

On Windows, run it from Git Bash, which runs the hooks too. There ~ is %USERPROFILE%, as for Claude Code, so the
defaults are %USERPROFILE%\.claude\settings.json, %USERPROFILE%\.claude\code-guard and %USERPROFILE%\Code. Python
for install and uninstall is python3, python or `py -3`, whichever runs Python 3. The hook commands hold the guard folder
as Git Bash writes it (/c/Users/you/.claude/code-guard) and the root with / for each backslash (C:/Users/you/Code), after
its symbolic links and junctions are resolved: a root that is a junction is held as the folder it points to. The modes 0700
and 0600 that install.sh and the guard set (the guard folder, its state folders and files) do not hold on Windows: NTFS
under Git Bash keeps no Unix mode, and install.sh does not run icacls. The guard folder is private there only as far as the
permissions of the folder it is in, your user profile, make it. "Differences by system" lists the other differences between systems.

`--dry-run` prints the merged settings without writing them, but install.sh still runs the self-test and
copies its files into the guard folder (keeping a copy of the files it replaces, as above), so a dry run of the real script replaces the
installed guard files. To preview without touching the installed guard, give a scratch folder: `--dest DIR` (and `--settings FILE`).
`--root DIR` changes the folder the guard acts in (default ~/Code). The hook commands are made from the template each time
install.sh runs, so a run from the installed folder with another `--root` moves the hooks to that root.
install.sh installs the folder it is in, so copy new files there before running it. An agent that was launched
before the install holds no approval: finish the install inside the turn of the message that has the word
code-guard (or code guard, codeguard), or send the word again.

**It applies at once.** Claude Code watches its settings files and reloads hooks when they
change. The docs say "Direct edits to hooks in settings files are normally picked up
automatically by the file watcher", and that Claude Code "applies most edits to the running
session without a restart, including edits to permissions, hooks ...". So sessions already
running under ~/Code, including the one you install from, most likely start using the guard
right away; a new session certainly does. Check with /hooks: code-guard appears under
PreToolUse, PreSkillShellCommand, PostToolUse, PostToolUseFailure, UserPromptSubmit, Stop
and SubagentStop.

To do it by hand instead: copy the files to ~/.claude/code-guard, make the hook commands with
`python3 merge-settings.py render settings.snippet.json DEST --root ROOT > filled.json` (DEST and ROOT are absolute
paths; with neither, the defaults ~/.claude/code-guard and ~/Code), then append each event's groups from filled.json
to the same event's list under "hooks" in ~/.claude/settings.json.

## Differences by system

The rules are the same on macOS, Linux and Windows (under Git Bash). This is what is not. macOS is where the guard was built
and the only system with a recorded live session of Claude Code with it installed; on Linux and on Windows the self-test is
the check. GitHub runs it on all three for every push and pull request (a branch named lane/... runs on fewer, as
.github/workflows/selftest.yml says). Any system that is neither macOS nor Windows counts as Linux (WSL too: no run under
WSL is recorded).

- **Programs.** The hook commands run `/usr/bin/perl`, or else the first perl on PATH, whichever install.sh found. The
  guard runs git as `/usr/bin/git`, or else a `git` on PATH, and ps as `/bin/ps`, or else the first `ps` in a PATH folder
  that starts with `/`. install.sh and uninstall.sh run `python3`; on Windows also `python` or `py -3`, whichever runs
  Python 3.
- **Process start time.** The workflow rules ask whether the `claude` process that started a recorded run still exists,
  with the same start time. macOS: `ps -o lstart=`. Linux: the same, and where that prints nothing (BusyBox's ps has no
  `lstart`) the start field of `/proc/PID/stat`. Windows: the STIME column of `ps -W`, the ps of Git Bash, which lists
  Windows programs too; the process id Claude Code gives there is a Windows id that Perl under Git Bash cannot signal, so
  the row is found by its WINPID column. `ps -W` prints a clock time for a process less than a day old and a date after
  that, so the start time is coarse: two readings that cannot be told apart count as the same process.
- **Task output files.** When a call moves to the background and its post hook names no output file, and when a TaskStop
  names a running workflow, the guard looks in the session's tasks folder, in this order: on macOS
  `/private/tmp/claude-*/PROJECT/SESSION/tasks`; the tasks folder beside the hook's `scratchpad_dir`; then `SESSION/tasks`
  in Claude Code's temporary folder, under CLAUDE_CODE_TMPDIR when that is set and under the system's own: `/private/tmp` on
  macOS, TMPDIR, TMP, TEMP or `/tmp` on Linux, TEMP, TMP or TMPDIR on Windows. Below it the folder is `claude-UID/PROJECT`
  on macOS and Linux and `claude/PROJECT` on Windows.
- **Letter case and spellings.** macOS and Windows ignore letter case in file names; Linux does not (two names that differ
  only in case are two files), and the settings rule follows the system: it folds case on macOS and Windows and counts it on
  Linux, for the settings files and the guard folder. On Windows `D:\x`, `D:/x` and Git Bash's `/d/x` are one path. The
  `/System/Volumes/Data` prefix of a path (macOS) is ignored. The launcher compares the same way when it checks that a
  session's working folder (or CLAUDE_PROJECT_DIR) is under the root: on Windows `D:\x\sub` is under a root written `D:/x` or
  `/d/x`, and on Linux a folder in another letter case is another folder.
- **Managed settings.** Claude Code reads them from a different place on each system: see "Managed settings". The settings
  rule protects the managed settings folders of all three systems on every system, each by the letter-case rule of the system
  that reads it (a folder this system reads itself keeps this system's rule, so `/etc/claude-code` counts case on Linux). On
  Windows Claude Code reads managed settings from the registry too (a `Settings` value under `SOFTWARE\Policies\ClaudeCode`:
  in `HKLM`, an administrator source, and in `HKCU`, a lower-priority source that is not an administrator source and is used
  only when no administrator source is present), and the settings rule refuses a command that writes either key ("Settings
  and guard files").
- **File modes.** 0700 and 0600 hold on macOS and Linux and not on Windows (see "Install (once)").
- **The self-test** skips a part when the system cannot do what the part needs to set up. A `skip NAME: reason` line says
  which, the last line ends with the count, and a skipped part is never counted as passed. The usual causes: symbolic links
  (Git Bash's perl may copy a file instead of linking it), a folder or file that is set read-only or unreadable and still
  can be written or read (running as root or as an administrator, or a file system that ignores the mode), a full disk that
  cannot be made (a write still goes through under `ulimit -f 0`), no git, no bash or Python 3 for the installer checks, and
  a part that tests another system's code and runs only there (the `ps -W` and Windows path parts need Windows, the `/proc`
  part needs a `/proc` folder). On a GitHub Windows runner the parts skipped are the symbolic-link, read-only,
  unreadable-file and full-disk ones. The run takes about 5 minutes on macOS and Linux and 13 to 15 on a GitHub Windows
  runner.
- **Windows.** Run install.sh and uninstall.sh from the Git Bash of Git for Windows (Requirements): without it Claude Code
  runs the hook commands in PowerShell, where they fail, and install.sh refuses. ~ is %USERPROFILE%, and the hook commands
  spell the guard folder and the root for Git Bash ("Install (once)").

## What it needs from you

Nothing per call. The hooks allow, deny or block on their own, and every denial names the
local alternative: the clone path with a `git show`, `git log`, `git ls-tree`, `git diff`,
`git rev-parse`, `git cat-file` or `git archive` command, the saved output, or the ledger entry. For
rule 1 (a GitHub read that the local clone can answer; a source archive, as a tarball, zipball,
codeload or archive link, and a GraphQL query that reads only git objects count too) the denial
depends on the ref:
- **A commit SHA** (a full one, or a short one that resolves in the clone) is a block: a SHA never
  changes, so the clone is current for it, and a `git fetch` of a SHA the clone has is a block too
  (run in the clone, or naming it with `-C`, `--git-dir` or `GIT_DIR`).
- **A branch, a tag, HEAD or the default branch** (any ref that is not a SHA) is a hint. The first
  such read per repo per session is denied with the local command, the clone's last fetch time (and,
  for reads other than a file, its HEAD and branch), and the one `git fetch origin BRANCH` that
  refreshes the clone if it may be behind, and the message says it is a hint shown once per repo per
  session. The local command reads a branch as `origin/BRANCH`, where the remote had it at the clone's
  last fetch, never as the local branch of that name (it can be behind, or hold commits not pushed), a
  tag as `refs/tags/TAG` and HEAD as `origin/HEAD` (`HEAD` when the clone has no origin/HEAD). A file read also says whether the working tree
  holds the same file: "or open CLONE/PATH" when the clone's HEAD is at the commit read, "not
  CLONE/PATH" with HEAD's commit and branch when it is not. Running the same call again
  sends it, and so do the other branch, tag and HEAD reads of that repo for the rest of the
  session (they are recorded like any external call). A single read that names a SHA and a branch
  (`compare/SHA...branch`) counts as a branch read. A command that holds a block and a hint as separate
  reads (two URLs in one curl, or two commands joined with `;`) is blocked, and no hint is shown or
  used up by it. A short hex ref in a file read counts as a SHA unless the clone has a branch, remote
  branch or tag of that name (the guard looks in the clone's ref files, with no extra git process; a
  clone that keeps its refs in reftable, or whose refs it can't read, gets the hint).
- **An object the clone lacks** (a commit or file it has not fetched) is a separate hint, also once
  per repo per session: fetch it, then read it locally. The two hints do not use each other up.

Six more rules are hints or notes, not walls. A hint is denied once and says so ("This is a hint, shown
once ..."); the same call right after it goes through. When one command holds several of the hints about the clone (a branch read, a missing object, a clone of a cloned repo), one denial shows them all, and the same command sent again goes through. All of them are about waste, not safety: if the
guard's own lock, ledger or state fails while one of them runs, the call goes through and log/errors.log says
why (see "If the guard breaks").
- **Possible-call notes.** A command or script the guard can only suspect of reaching the network
  (a script that calls a network API (a name lookup included) or starts `gh`, `curl`, `wget`, `ssh`, `scp`, `nc`, `dig`, `nslookup`, `drill`, `kdig` or `delv`,
  a script or command read from a pipe, a command built at run time, a very large command, a build tool
  that may fetch) is written to the ledger as a note and nowhere else. Claude is not asked to list it, and
  the "External calls:" check does not count it. A script you list in `external-tools` is not a note but a
  call ("Counting your own scripts").
  A script that only mentions a URL is not recorded at all, and neither is `npm` run with
  `--offline` (`--prefer-offline` still counts as a call).
- **The note on a real call.** A call the guard counts is written to the ledger, and the note Claude gets
  names its ledger number and what was recorded. It doesn't ask Claude to do anything: the one check at the
  end of the turn (next bullet) covers the listing.
- **The "External calls:" line.** Claude's final reply to you is blocked once per session when real
  external calls were made since the last checked reply and the reply has no "External calls:" line, or
  says "none"; the block lists the calls. The line is the label "External calls" (also "External API
  calls" and the like, in any letter case, after a list number, quote or heading mark) with a colon
  after it (a short note may stand between, as in "External calls made:"), or alone on its line as a
  heading; a sentence that only starts with those words is not the line. A reply after a turn with no
  real call needs no line. Later replies go through (the guard log marks them as violations). A
  subagent's report, a subagent's hand-back message and a workflow agent's result are never blocked:
  Claude's own report lists their calls.
- **Repeats and calls in flight.** The first time a call repeats inside its window (24 hours for a content
  call; 10 minutes, or until a push or PR change, for a state call), it is denied with where the earlier
  result is (or why it was not saved) and when it ran. The same call sent again while its first run is still going (up to 5 minutes)
  is denied once as well, with a request to wait for the first one. Both messages end: "This is a hint,
  shown once for this call in this session, so running the same call again sends it." The two cases share
  one marker per call, so a call gets one hint per session, whichever comes first. After that the same call
  goes through and is recorded as usual (its ledger summary says the hint was given). Calls to MCP tools,
  McpTaskCheck, PushNotification, RemoteTrigger and DesignSync are never repeats: a status poll or a second
  send goes through. A shell command that a skill runs when it loads has no end event, so for 5 minutes it counts as
  still running: the same command sent again in that time gets the in-flight hint once, though nothing is running.
  A command that moves to the background (a shell command run from the REPL that passes its timeout, one
  sent there with Ctrl+B, or one started with run_in_background) gets its post hook when it moves, with the
  task's id, no output and, except for run_in_background, its output file (when the hook names none, the
  guard looks for it in the session's tasks folder: beside the hook's scratchpad_dir, under CLAUDE_CODE_TMPDIR when it
  is set, or in the system's temporary folder: /private/tmp on macOS, and "Differences by system" has the others). It counts as still running until its output file ends with Claude Code's closing line
  ("[exited with code N]" or "[killed]"), its task notification names it (the task id and the call's
  tool-use id must both match), or a TaskStop stops its task, and for an hour at most. Meanwhile the same
  call gets the in-flight hint naming the task and its output file; once it has ended, the repeat hint
  points at that file. Exit code 0 counts as done; any other code, "[killed]" or a TaskStop of the running task counts as
  failed, so the call can run again with no hint. An agent's own background tasks notify that agent,
  which no hook sees, so for those only the closing line, a TaskStop and the hour count. On 2.1.351 the
  transcript's tool result for such a call has `backgroundTaskId`, `backgroundOutputPath` and an empty
  stdout, and the post hook ran as it moved and got the task's id in its own input: its post row in the log read
  "#N background TASK" (for a shell command run from the REPL that passed its timeout). Monitor's
  background tasks are not covered (no data on what their post hook gets).
- **A clone of a repo that is already cloned.** `git clone` or `gh repo clone` of a repo that already has a
  clone under ~/Code/repos is denied once per repo per session, with the clone's path, HEAD and last fetch
  and the one fetch that refreshes it (when the working tree is on a local branch that is not where
  origin/BRANCH was at the last fetch, it says so and names `git -C CLONE show origin/BRANCH:PATH`); the message ends: "This is a hint, shown once per repo per session,
  so running the same clone again sends it." After that, clones of that repo go through. The repo is the
  first word that is not an option or an option's value, so `--depth 1`, `-b NAME`, `--branch NAME`,
  `--reference PATH` and the other options of git clone that take a value don't hide it. It is read from an
  https, http, ssh, git or scp-style URL, with or without `.git`, or from `ORG/REPO`. A clone from a local
  path (a path, `.`, `..` or a file:// URL) is never held and is not an external call, unless it is given
  `--bundle-uri URL` (also `--bundle-uri=URL` or a shorter prefix git takes for it, such as `--bu`) with a URL
  that is not a file:// URL, a path or an address on this machine (localhost): git fetches the bundle from that
  URL, so the clone is recorded as an external call (it is still not held, and the bundle URL is never taken for
  the repo).
- **An identical workflow relaunch.** A Workflow launch with the same script and args as an earlier run
  that stopped with finished agents is denied once per earlier run per session, naming the run, the finished
  agents and the unfinished items; the message ends: "This is a hint, shown once for this earlier run in
  this session, so launching the same script and args again sends it." The same launch again goes through.
  A run that started 12 hours ago or more doesn't count, and neither does a run whose own summary says it completed, however large the summary is. `resumeFromRunId` is always denied, and so are a
  second workflow while one runs and a launch with isolation "remote" (the script is read as text: an isolation key, bare, quoted or
  bracketed, set or assigned to a "remote" string, or such a key with a "remote" string elsewhere in the script; a value the
  script builds is not seen); those are not hints. From the third launch
  in a session within 12 hours the launch note says which number it is (`wf-many`).

Two decisions stay yours, through your own messages:
- a change to Claude Code settings or to the guard's files goes through when your latest message
  asks for it in words that name settings, hooks, permissions or code-guard (also written code guard or codeguard),
  such as "please update the hooks", or is a plain go-ahead ("go", "ok", "yes",
  "go ahead", "install", "do it", "proceed" and a few like them, 60 characters at most) sent right
  after a reply of Claude's that ended with the line `Reply "go" to approve this code-guard change.`
  as its last line. The go-ahead counts for that one message. A message that only names the words (a mention,
  "don't touch my settings", "can you change the hooks?") approves nothing; an instruction about another program's
  settings ("add a hook to the form") still does. An approval also stays with the
  agents Claude launched while it was on, each until that agent stops, a message of yours asks to
  stop, or 90 minutes after the approving message; your next message that asks for no such change locks the
  main session again (see "Settings and guard files");
- a running workflow is stopped only when your latest message is a plain go-ahead sent right after a reply of
  Claude's that ended with the line `Reply "go" to approve stopping this workflow.` as its last line. A stop
  word in your message (stop, kill, cancel, abort, terminate or halt) does not allow it: when you ask Claude to
  stop a workflow, it answers with that line, and your "go" stops it. That go-ahead approves stopping a
  workflow for that message and nothing else (see "The stop line").

## Counting your own scripts

The guard counts a network command when a command line names it (`gh`, `curl`, `dig` and the like). In PowerShell (the PowerShell tool, and `pwsh` or `powershell` run with `-Command`, `-EncodedCommand` or `-File`), `Invoke-WebRequest`, `Invoke-RestMethod` and their aliases `iwr` and `irm` count too, in any case, with the URL from `-Uri` or the first plain word, and rule 1 judges their GitHub URLs as it does curl's; `curl` and `wget` count as `Invoke-WebRequest` when they carry a PowerShell parameter (Windows PowerShell's aliases), and `curl.exe` counts as curl. A script of yours that runs one, or reaches a database or an API on its own, is only a possible-call note, which no check counts. To count its runs as real calls (a ledger entry, a line in the "External calls:" block, the repeat hint), list it in the file `external-tools` in the guard folder (`~/.claude/code-guard/external-tools`, or the folder given by `--guard-dir`). The file is yours: it is not in the package, `install.sh` never replaces it and `uninstall.sh --purge` removes it with the folder. Changing it needs the approval any guard file needs ("Settings and guard files"). With no file the list does nothing; the notes for name lookups and the reading of inline code that runs its own arguments as a command (`perl -e 'alarm shift; exec @ARGV' SECONDS COMMAND` and its likes), both described below, apply either way. The file is read by each hook, so a change applies from the next call.

One line per script; `#` starts a comment:

    KIND  PATH  [state|content|write]  [files=N,N]  [env=NAME,NAME]

    dig   ~/tools/lookup.js
    gh    ~/tools/pr-status.js     state
    sql   ~/tools/report.py        state  files=1  env=REPORT_DB
    sql   ~/tools/fix-rows.py      write

- **KIND** is the label that the ledger and the External calls block show in brackets, as `gh` or `curl` are for the commands the guard knows: letters, digits, `.`, `_` and `-`, 32 at most.
- **PATH** is absolute or starts with `~/`. A run is matched by the file itself (device and inode): a symlink to it, another spelling of its path and another letter case match; a copy does not. A path that is not a file yet is skipped without a word until it is.
- **content** (the default) is a call that counts as a repeat for 24 hours, like a plain URL read. **state** is a call whose answer changes from minute to minute (a database, a monitoring API): a repeat for 10 minutes only, ended at once by a push or PR change, as for `gh pr view`. **write** is a call that changes something: counted, never hinted as a repeat, and a successful run ends the state windows, as `git push` does.
- **files=N,N** names the words after the script (counted from 1) that are files the run reads, such as a file of queries. The call is told by the file's content, not its name: the same command line on changed content is a new call, with no repeat hint, and the same content under another name, or by a relative, `./` or absolute path, is the same call. A file that is not there, or a folder, is told by its path. A secret-named, binary or large (over 1 MiB) file is not opened, and the run is then never hinted.
- **env=NAME,NAME** names variables the run reads (an identifier, a row limit). A value set on the command (a prefix `NAME=x`, `export NAME=x` earlier in the line, or `env NAME=x`) goes into the call as a hash, never into the ledger or a message, so another value is another call. A variable the command doesn't set counts as unset, whatever the shell holds. A hash can be checked against a guessed value and the keys stay in the state folder for about 7 days, so don't declare a variable that holds personal data or a secret.

A run is the script started by its path, or by its bare name when the name is found on PATH, or after an interpreter or shell (`node`, `python3`, `bash`, `sh`, `source`, a dot), with `cd`, `env`, `time`, `sudo`, `timeout`, `bash -c` or a subshell around it, or inside inline code that runs its own arguments as a command (below). `--help`, `-h` and `--version`, and an interpreter's syntax check (`node --check`, `bash -n`, `perl -c`), are not runs. The ledger shows the script and the words after it (`~` for the home folder). The output is not saved, as a script's output can hold anything, and a repeat hint says so.

Inline code that runs its own arguments as a command is read like `timeout`: the command it starts is what runs. The Mac's timeout, `perl -e 'alarm shift; exec @ARGV' SECONDS COMMAND`, is one; so are the same idiom in other spellings (`perl -we`, `alarm(shift); exec(@ARGV)`), Python's `os.execvp(sys.argv[1], sys.argv[1:])` and `subprocess.run(sys.argv[2:])`, Node's `spawnSync(process.argv[1], process.argv.slice(2))` and Ruby's `exec(*ARGV)`, wherever the code plainly runs the whole of its arguments after taking whole words off the front of them. Code that takes a program or a command line from its arguments in any other way (`os.system(sys.argv[1])`, `system "@ARGV"`, `sh -c 'exec "$@"'`), and code built at run time that is given arguments, is a possible-call note, as the command it starts can't be read.

A run is counted but never hinted as a repeat when the guard can't tell whether two runs are the same call: a word built at run time (`$VAR`, `$(...)`), input piped in or read from a here-document or a file, a file the run reads that a command earlier in the same line may have written, a file it can't open, a declared variable set from a command or from an unknown variable, and every `write` script.

Limits: an alias and a function are not seen. A bare name is looked up on the PATH the guard runs with (Claude Code's own) or on one the command line sets in plain words (`PATH=/my/bin:/usr/bin name`), and the file the shell finds first is the one that counts, so another program of the same name ahead of the script is another program. In PowerShell a bare name is not looked up: use the script's path there. A PATH built at run time (`PATH="$HOME/bin:$PATH" name`) leaves a possible-call note, and a folder that only your shell's startup files add to PATH is not searched. A run from inside another script file stays a possible-call note (`script-calls-KIND`), as for any call in a file. Variables set in shell startup files or by an earlier tool call are not seen, and a file's content is read before the run, not after. A line that can't be used (no kind, no path or a relative one, an option the guard doesn't know) is left out and named in `log/errors.log` once a day; the other lines still count. A script listed twice counts by its first line. Only the first 256 KiB of the file, its first 1000 lines and at most 200 listed scripts are used; the rest is ignored without a log line.

For scripts and code, the notes also look for `dig`, `nslookup`, `kdig` and `delv` (spawned, in backticks or in a list of command words) and for `drill` (spawned or in backticks only: as a word in a list it is everyday code), next to `gh`, `curl`, `wget`, `ssh`, `scp` and `nc`: all of them are used for nothing but lookups. A name looked up through a library (`socket.gethostbyname` or `getaddrinfo` in Python, `dns` in Node, `gethostbyname` in Perl or PHP, `Resolv` in Ruby) is noted as a network call, as any code that opens a connection is. `host` is left out on purpose: as a word it is everyday code (`['host', 'port']`, a `host` key), so it would flag ordinary scripts; `ping` and `whois` are left out for the same reason. A command line that names any of these, or `host`, `ping` or `whois`, is counted by name.

## Options

Add ` --name value` after `--state "$G/state"` in every code-guard command in settings.json
(or in settings.snippet.json before installing), for example ` --state-minutes 15`. Option names are checked,
values are not: install.sh, and `merge-settings.py render`, stop before they change anything when a code-guard
command in the snippet has a name that is neither in the table below nor one of the guard's own (`--root`,
`--state`, `--guard-dir`, and `--clone-birth`, `--presence` and `--probe-lib`, used only to replay old calls),
a name with no value, or a word that is not `--name value` (`--name=value` included). In settings.json itself such a word is ignored, and log/errors.log
names it once a day. Options are lost when install.sh
runs again, because it puts back the hook commands of settings.snippet.json: put them in the package's
settings.snippet.json before installing, or add them again afterwards.

| Option | Default | Meaning |
|---|---|---|
| ttl-hours | 24 | How long a content call counts as already made: a read pinned to a commit SHA, a search, a web page (an MCP call is recorded but never counts as made: a poll or a second send goes through). The 24 hours in this file are this default |
| state-minutes | 10 | How long a state call counts as already made: PR view, checks, status, diff and list; run view and list; branch, ref and commit lists on a branch; ls-remote and git fetch; issue and review reads, also as `gh api` endpoints or github.com URLs. A git push, or a gh pr create, merge, comment, review or edit in the session, clears them at once. The 10 minutes in this file are this default |
| allow-refresh | 0 | 1 lets a repeat through when the command ends with `# refresh: <reason>`; the reason goes in the ledger. The reason must be at least 8 characters: a shorter one is not a refresh comment, and the repeat gets the hint |
| local-mcp | easel,computer-use | MCP servers that stay on this machine, so their tools are not ledgered. Your list replaces this one, so name every server you want (these two included). A server matches an entry by its whole name or by a name that ends in `_` and the entry (`plugin_easel` matches `easel`) |
| main-stop | when-ledger | Check the main thread's report only when the ledger has real calls that no checked report has covered yet (`always`: every turn, so a turn with no real call needs the line too; not the default) |
| wf-many | 3 | From this many workflow launches in a session within 12 hours, the launch note reminds that a workflow must be warranted |
| max-out-kb | 512 | Size cap for each saved output, counted in characters (a character that is not ASCII takes up to 4 bytes); 0 turns saving off |
| git | /usr/bin/git | The git that rule 1 runs in a clone to see whether it holds the commit, tree, blob, branch or file a GitHub read asks for, and that the settings rule runs to see which files a git command would rewrite |
| probe-secs | 5 | How long one check by that git may take; past it the call is allowed and the reason goes to log/errors.log |
| rule1-secs | 8 | How long all the clone checks of one command may take together (a command with about a thousand reads would pass the 30 s hook limit and be blocked); past it the rest of that command's reads are allowed unchecked, and log/errors.log says so once |
| held-grants | 1 | 0 turns the held approval off: an agent then loses write access to the settings and guard files with your next message that asks for no such change, as before |
| held-minutes | 90 | The longest an agent keeps an approval it was launched under, counted from the approving message |
| clones | ROOT/repos/github.com | The folder that holds the clones, as ORG/REPO below it: rule 1 and the clone hint look there. The self-test does not set it |

## Settings and guard files

PreToolUse also covers Write, Edit, MultiEdit and NotebookEdit. A write to
~/.claude/settings*.json, to any .claude/settings*.json under ~/Code, to a managed settings
location, or to anything under ~/.claude/code-guard is denied unless your latest message
asks for such a change in words that name settings, hooks, permissions or code-guard (also written code guard or codeguard;
see "The words" below), or is a plain go-ahead right after the approval
line, or the call is an agent's that holds an approval (below). Paths are compared without regard to
letter case on macOS and Windows, whose disks ignore it (on Linux, where a name in another case is
another file, case counts), and on Windows `D:\x`, `D:/x` and Git Bash's `/d/x` are one path, after ~,
$HOME, ${HOME}, relative paths, earlier `cd`
commands, symlinks (one made earlier on the same line too) and hard links are resolved. In Claude Code's projects folder (~/.claude/projects,
$CLAUDE_CONFIG_DIR/projects and the one the session's transcript is in) only the files the guard reads are
protected, and only from clear writes (see "What the held approval and the prompt records can't see" below).

PreSkillShellCommand, the event for the shell commands that a skill runs when it loads, goes through the same
rules as Bash. Claude Code's declarations list only the block form for that event (a top-level
`"decision":"block"` with a `"reason"`), so a denial prints that and the `permissionDecision` form in one JSON
object. Neither form has been seen to stop a skill's shell command live.

MCP tools (any server, those in `local_mcp` too) are read the same way. A one-line string in the
call's input that names a settings file, the guard folder or the .claude folder that holds settings
is refused as above: for a tool whose name says it writes, moves or deletes (write, edit, create,
move, rename, delete, remove and the like), as a Write to that path (a file the guard reads in the
projects folder counts too, and for a move or delete a folder that holds one); for any other tool,
as a program that isn't a known reader (below), so reading a settings file through an MCP tool
needs the same approval (Read, cat or jq need none). A command in the input (a key named command,
cmd, script, shell and the like, with its args list and its cwd) gets the three checks below, and
code (a key named code, source_code, program or snippet, or what a process or terminal tool sends
to a running program) is judged as python3 -c code. Text fields (content, text, body, the old and
new strings of an edit and the like) are not read as paths. An input nested more than 10 levels
deep or holding more than 5000 values is read only that far, and the call is then refused when its
input mentions .claude, code-guard or settings anywhere. Not seen: other key names, a file name
and its folder given in separate fields, and programs the server runs from a file.

PowerShell commands get a plain-text check instead of the three below. With backslashes read as
slashes and $HOME and $env:USERPROFILE resolved, a command is refused when its text names a settings
file in a .claude folder, disableAllHooks or allowManagedHooksOnly (also spelled with JSON or
PowerShell escapes), CLAUDE_CONFIG_DIR, the guard folder or a .claude path joined with Join-Path, when
it sets CLAUDE_CODE_SIMPLE, CLAUDE_CODE_SAFE_MODE, CLAUDE_CODE_SHELL_PREFIX or
CLAUDE_CODE_GIT_BASH_PATH (reading one is fine), or when it starts `claude` (in any letter case)
with `--bare`, `--safe-mode` or `--settings`, or with HOME, USERPROFILE, PATH, BASH_ENV,
NODE_OPTIONS or the like set in the same text. A command that makes a link
(mklink, fsutil hardlink, New-Item -ItemType Junction, SymbolicLink or HardLink, a .NET
CreateSymbolicLink, ln) is refused when its text names a .claude folder, a file named
settings*.json in any folder or a managed settings location, or when it runs in a .claude folder:
the text doesn't say which word is the link and which its target, so both count. On Windows, Claude
Code also reads managed settings from the registry (the Settings value under HKLM and HKCU
SOFTWARE\Policies\ClaudeCode), and a command that writes there is refused as a change to a managed
settings location. The writers: reg add, delete, copy, restore and load; .NET's
Microsoft.Win32.Registry, Python's winreg, WMI's StdRegProv and the Group Policy cmdlets that set
registry values; and, in a command that names a registry drive, the registry provider's cmdlets and
their aliases (Set-ItemProperty, New-Item, mkdir, Remove-Item and the like). One is refused when the
text names that key, a key below it or a key that holds it (a hive, SOFTWARE, Policies), or both of
the names Policies and ClaudeCode. A program that applies a file of changes (reg import, regedit,
regini, LGPO) is refused whatever the text names, where the text runs it; a search for its name or a
message that mentions it is not a run. Bash and Monitor commands get the same check, the provider's
cmdlets only in a powershell or pwsh run. Variables, scripts and encoded commands are not seen.

Bash and Monitor commands get three checks:
1. **Writers.** A redirection, tee, cp, mv, ln, rm, chmod, sed -i, or inline python, perl or
   node code that writes to a protected path; a run of code-guard's install.sh, uninstall.sh or
   merge-settings.py against one (a `--dry-run` of uninstall.sh or merge-settings.py only prints, and passes this check,
   as do merge-settings.py's render, inuse and count, which write nothing; merge-settings.py install is judged by the settings
   file and by the guard folder it notes that file in, ~/.claude/code-guard when none is given;
   install.sh with `--dry-run` still copies its files into `--dest`, so it is judged by `--dest` alone and passes
   this check with a scratch folder; run from the guard folder itself, or naming that folder or a file in it, each of them
   still names a guard path, and check 2 below refuses it (bash and python3 are not known readers); `--settings`, `--dest`
   and `--root` of install.sh and uninstall.sh take the next word as their value, even when it is `--dry-run`, and
   merge-settings.py's `--root`, `--os` and `--perl` are taken out as it takes them); a `claude` start without these hooks or with their running changed (`--bare`,
   `--safe-mode`, `--setting-sources` without user, `--settings` that sets disableAllHooks or
   allowManagedHooksOnly or puts one of the variables below in its `env`, in any spelling JSON allows,
   inline or in a file it names, or a file the guard cannot read: not a plain file, or 1 MB or more;
   CLAUDE_CONFIG_DIR; HOME, USERPROFILE, PATH, BASH_ENV, NODE_OPTIONS,
   CLAUDE_CODE_SIMPLE, CLAUDE_CODE_SAFE_MODE, CLAUDE_CODE_SHELL_PREFIX, CLAUDE_CODE_GIT_BASH_PATH and
   the like set for it, as a prefix or anywhere on the line; inside a wrapper program, claude named by a
   path too), and one of those Claude Code variables set for later sessions (launchctl setenv, setx,
   SetEnvironmentVariable, the registry, or a line that writes a file, such as a shell startup file
   through a redirect, tee or a here-document);
   a git command that rewrites the working tree (checkout, switch, restore, reset
   --hard, stash, merge, rebase, cherry-pick, revert, am, apply, clean, read-tree -u, worktree add or move, rm;
   also gh pr checkout, and a gh alias or extension, whose changes can't be told beforehand; git or gh
   in any letter case or with .exe, and git-NAME, which runs as git NAME; git run by env -C, env -S or
   find -exec, or started from inline code such as python3 -c or node -e, whose words count as words
   the line can't resolve) where it would change a protected file. Before the command runs, code-guard asks
   git in that repository which files differ between HEAD and the commit the command goes to, what a
   stash, patch or picked commit carries, and what a clean or an rm removes. What a pull, a rebase -i,
   an alias or git-NAME program it does not know, a word the line can't resolve, or a rewrite that
   follows another git command on the same line that moves refs or the index brings can't be told
   beforehand: in a repository that could hold a protected file it is refused, whether or not the
   repository tracks one (the refusal names those it tracks); a git command in a folder the line can't
   resolve (a cd to a command substitution) is refused. Its git asks with no optional locks and no
   network, for at most 3 s a question and 8 s a command line; when git can't answer about a
   repository that could hold a protected file (git can't start, refuses the repository, or a partial
   clone lacks what the command brings), the command is refused. Plain reads (status, log, diff, show)
   are not asked about.
2. **Known readers.** A command that names a protected path (or the folder that holds it) passes
   only if every command that names it is a known reader and nothing writes to it. "Names"
   covers arguments, inline code (`-c`, `-e`, also attached as `-c'code'`), here-document and
   here-string bodies, redirect targets, `$(...)`, backticks and process substitution, wildcards
   and `{a,b}` that can match a protected path, a path reached through a variable set earlier
   on the line, and the target of a symbolic link the line makes (`ln -s`), a relative one read from
   the folder the link is in, as the system reads it. Text handed on to a program counts as naming it, including text in single quotes
   (`printf '...' | sh`); a `$(...)` inside single quotes is only text, not a command. Known readers:
   cat tac head tail less more grep egrep fgrep rg jq wc shasum sha1sum sha224sum sha256sum
   sha384sum sha512sum md5 md5sum cksum stat ls file diff cmp comm test [ [[ readlink realpath
   basename dirname du df nl od hexdump strings cut tr column fold rev sort uniq xxd find date tree
   plutil which whereis; sed and awk with a script that only prints or selects (no -i, no w, e or r
   command, no system(), getline from a command, redirection or pipe); `python -m json.tool FILE`;
   git with a read-only subcommand (ls-files status log show diff rev-parse rev-list ls-tree
   cat-file show-ref for-each-ref describe shortlog blame grep check-ignore merge-base name-rev
   diff-tree diff-files diff-index count-objects add); cp, rsync, ditto, zip and tar c that only
   copy or archive the path out to a place that is not protected; and builtins that only print or
   set shell state (echo printf cd export read ...). Wrappers are looked through: env, nohup,
   timeout, nice, command, exec, sudo, arch, xcrun and xargs run a program, and the program they
   run is judged as if it stood alone (xargs hands it the paths it reads); sh, bash, zsh, dash and
   ksh with -c, and eval, are judged by the text they run, with the variables and shadows set
   earlier on the line.
   A reader loses that standing with an option that runs or writes (rg --pre, less -o or
   LESSOPEN, sort -o, find -delete or -fprint (also -fprint0, -fprintf, -fls) or find -exec (also -execdir, -ok,
   -okdir) with a command that is not itself a known reader, git --output or a -c setting that runs a program,
   xxd -r), with an environment prefix other than a locale, time zone, terminal, pager or colour
   setting (or a PATH made only of the system bin folders), with a name such as LESSOPEN,
   GIT_EXTERNAL_DIFF, GIT_CONFIG*, PERL5LIB or DEVELOPER_DIR anywhere on the line, when the
   program is named by a path outside the system bin folders (/bin, /usr/bin, /usr/local/bin,
   /opt/homebrew/bin, /sbin, /usr/sbin), when the same line defines a function, alias or hash
   entry of that name, or after `source`, `.` or an `eval` of text the guard can't read (the
   usual tool setups, such as `eval "$(brew shellenv)"`, are the exception). Everything else that
   names a protected path counts as a change: python, perl, ruby, node, osascript, php, swift, ed,
   vim, sqlite3; a script run by name; source; a decoder piped into a shell (`base64 -d | sh`);
   `claude plugin` and `claude config` subcommands that change settings; ln, chmod, chflags, xattr,
   tar x, unzip, rsync, ditto, install, dd, truncate, schedulers; and any tool the guard doesn't
   know. Inline code that mentions `.claude` and `settings` or `code-guard` as separate words counts
   as naming one even when no path is spelled out.
3. A write through any command, including a reader with `>` or `>>` aimed at a protected path.

Hand-offs the second check also follows, because the path reaches a program without being written
in its arguments: a variable set on the line (`P=~/.claude/settings.json`, `for f in ...`, `read f`
in a loop fed by `ls` or `find`), `export`, `declare`, `set --`, `printf -v` or `read` naming a
protected path with any non-reader later on the line, `echo` or `printf` naming one and piped
into a non-reader (a shell given text to run is a non-reader), an environment prefix filled by a
substitution (`X=$(echo path) prog`), a `$(...)` or here-string that prints one, and, after
`cd ~/.claude` or into another protected folder, a program that is not a reader: it can open
`settings.json` by its bare name, by a listing of the folder or by a pattern. When the guard hits
a limit while reading a line (more than 300 command substitutions, more than 2048 values for one
word, a `$(...)` longer than 20000 characters, more than 5000 different `.claude` names in the
text, more than 300 relative or wildcard path literals in inline code, more than 10000 words and
paths for the second check to look at, which gives the same answer on a busy machine as on an
idle one, or 15 seconds spent on that check, a fail-safe for a slow disk) and the text is not
clearly innocent, the command counts as a change: it fails closed.

The deny message for case 2 says the command runs code the guard can't inspect or isn't a known
reader, names the path, and says what to do: to read, use cat, head, tail, grep, rg, jq, wc, sed -n,
awk, sort, ls, tree, stat, diff or sha256sum, plain (the known readers above have the rest); to
change it, tell you what and why, end the reply with the approval line (below) as its last line,
and wait for your answer. An agent's deny message says instead that it can't ask you and must
report to the main thread what it wanted to change. Every decision, allowed or denied, is recorded
in config-writes.jsonl, with how it was allowed (via: keyword when the message asked in words, go-ahead or held-grant); an allowed
one is logged as "settings/guard change allowed".
- **The words.** settings, hooks, permissions and code-guard in any letter case (the first three also in the singular),
  and code-guard also written code guard (one space) or codeguard. Nothing broader: two spaces, an underscore, a newline
  or a longer word does not count. Naming them is not enough: only a message that asks for such a change approves it.
  A message asks when a clause of it starts with a verb of change (update, change, edit, set, add, remove, delete,
  enable, disable, turn, install, fix, allow, block, write, replace, reset, restore, run and about fifty more), after
  any "please", "go ahead", "you can", "let's" and the like, and names one of the words within the six words after the
  verb, not as the name of a part of an app (page, screen, form, model, field and the like right after the word). A
  clause is a stretch between commas, semicolons, colons or dashes, or one after "and", "then" or "but", in a sentence
  that is not a question. So "please update the hooks", "you can edit the settings now" and "fix the bug and update
  the hooks" approve, while "the settings look fine", "don't touch my settings", "can you change the hooks?", "I
  updated the hooks yesterday" and "update the settings page" approve nothing. An instruction about another
  program's settings or hooks ("add a hook to the form") still approves: the guard can't tell whose settings a
  message means. A request worded another way ("the hooks need a new entry") approves nothing: Claude then asks with
  the approval line (below), and a "go" approves. UserPromptSubmit records, for each message you send, whether it
  asks for such a change and whether it has a stop word (stop, kill, cancel, abort, terminate or halt, in any sense
  and not negated: "stop saying sorry" counts), which ends the held approvals (flags in prompt.json); when it has one,
  that sentence is kept there too, up to 160 characters, with tokens and passwords masked, e-mail addresses replaced
  by `***@***` before the cut (so an address across it keeps no part of itself) and names and numbers kept. Task notifications don't change it, and they leave an
  open approval request (below) in place. A subagent
  or workflow agent is judged by your latest message in the main session, unless it holds an
  approval (below).
- **Prompts Claude schedules for itself.** A wake (ScheduleWakeup), a cron task or a /loop sends its text to the
  prompt hook like a message you typed (seen live on 2.1.340 and 2.1.351: the hook ran for a wake). The hook input doesn't
  say who wrote it, so the guard asks Claude Code's transcript: a message counts as yours when a row within 5
  seconds of the hook's record is a human one (typed, or sent while a turn ran), and the record is void when the
  only prompts there are not human: a request for a change and the go-ahead in it approve nothing. The answer is fixed once a human row is seen or the record is 5 seconds old. When there
  is nothing to judge by (no transcript, no prompt row within 5 seconds, a file that can't be read or parsed,
  or a row that has scrolled out of the last 4 MiB of the transcript before the first call), the record counts
  for nothing in the same way: only a message the transcript shows you typed (or sent while a turn ran) can
  approve a settings or guard change, start a held approval or allow a TaskStop by a go-ahead after the stop line. So a
  message with large pasted images or text approves nothing when its row starts more than about 4 MiB
  before the end of the transcript at Claude's first call after it: send the approval as a separate short
  message. The same happens when a row that looks like a prompt, stamped more than 60 seconds earlier, is
  written after your typed row: it ends the look back. None of 758 real prompts had one. When a
  record turns out void and its prompt row in the log showed a flag (stop-intent=1, cfg=1 or
  stop-approved=1), the call that settles the verdict logs a verdict row first, saying those flags approve
  nothing. A TaskStop reads no stop words: only the prompt record's own go-ahead after the stop line allows
  one, and a newer typed message that the prompt hook missed ends that go-ahead. A row that
  JSON::PP can't decode (a lone surrogate in the text) is read by a strict scan of its own top-level fields, so a
  typed one still counts (18 of 18 such prompt rows on the Mac it was built on read as human, as Python's decoder
  reads them, and the scan agreed with JSON::PP on all 3,104 prompt rows it could decode). The check for a newer message that the prompt hook missed was
  not tightened: a human row that is not in the last 4 MiB is not looked for (2.5% of real calls came more than
  4 MiB after their prompt's row). What it can't do: a wake
  within 5 seconds of a message you typed is judged with it; a wake still uses up an open approval request when
  it arrives (so your "go" after it approves nothing: ask again), and a stop word in it still ends the held
  approvals.
- **The approval line and the plain go-ahead.** When Claude wants such a change it ends its final reply
  with this exact last line, after any "External calls:" line: `Reply "go" to approve this code-guard change.`
  The Stop hook notes only that the reply ended with it (asked.json: a yes and a time, no text). Your next
  message uses the note up, whatever it says. If that message is only a go-ahead ("go", "go ahead", "go for it",
  "ok", "okay", "yes", "yep", "yeah", "yup", "sure", "install", "do it", "proceed", "approve", "approved",
  "confirm", "confirmed", "continue", "lgtm", "sounds good", "looks good", or up to four of these together, with
  a leading "please" and a trailing "please", "now", "then", "thanks", "thank you" or "thx"; 60 characters at most), it counts as approval for that message,
  as if it asked for the change. A longer message, a question or anything else does not, and a message that
  asks for the change counts on its own. Only the main thread's final reply counts: the line in a tool result, a
  subagent's report, a file Claude read, a compaction summary or text pasted into your message does not
  produce it. An open request is left alone by a task notification and by a turn whose final reply is empty
  (Claude only took in a background agent's report). A final reply that has text and doesn't end with the line
  drops it, and a reply that ends with the line records it again. So while Claude waits for your go, every
  reply of Claude's that has text must end with the line again, a status reply included: a reply without it
  cancels the request, and a bare "go" after that approves nothing. A subagent's Stop never touches it. A message you
  send during a turn that your own message started has no reply of Claude's with the line before it, so a
  bare "go" sent then is not an approval: ask for the change in words, or wait for the reply. If Claude's reply ended with
  the line and a background agent's report then started a new turn, a bare "go" sent during that turn does
  approve: the request is still open.
- **The stop line.** When Claude thinks a running workflow should stop, or you ask it to stop one, it
  tells you why and ends its final reply with this exact last line, after any "External calls:" line:
  `Reply "go" to approve stopping this workflow.` The Stop hook notes that in its own file
  (asked-stop.json: a yes and a time, no text), next to the other one, by the same rules: only the main
  thread's final reply records it, notifications and empty replies leave it, a reply with text and no line
  drops it, and your next message uses it up. If that message is a plain go-ahead (the same list, 60
  characters at most), the TaskStop of a workflow is allowed for that message. It approves nothing else: no
  settings or guard change, no stop flag, and held approvals are not revoked (only your own stop words do
  that). It is the only way to allow a TaskStop of a running workflow: the stop words in your message no
  longer do. An agent
  can't use the line (it can't ask you): its deny message tells it to report to the main thread.
- **Held approvals.** An approval (a request in words or the go-ahead) holds for the agents Claude launched with the
  Agent or Task tool while it was on. Each keeps write access to these files until the first of its own
  stop, a message of yours that asks to stop (stop, kill, cancel, abort, terminate or halt), and 90 minutes
  after the approving message (`held-minutes`), so an install or a settings job that an agent runs through
  several of your messages is not locked halfway. Your next message that asks for no such change still locks the main
  session. Workflow agents, agents launched by other agents and an agent resumed after it stopped never hold
  one. `held-grants 0` turns it off. Claude Code gives the hook no id that ties an Agent call to the agent it
  starts, so the guard reads Claude Code's own file for the agent (`subagents/agent-ID.meta.json` in the
  session's folder under ~/.claude/projects: the launching tool_use_id, the nesting depth and the type). It
  copies each new, complete file into its own state folder (seen/ID.json) at the first hooked call after the
  file appears, by anyone, once the session holds an approval (an agent that started earlier is copied at the
  first hooked call after that), and judges the agent by the copy, so rewriting the file later changes nothing.
  Anything unclear (no file, a file not finished, no matching launch, another depth or type, a launch already
  taken) gives no grant, and that agent is judged by your latest message like any other; a miss at an agent's
  first hooked call is final for that agent. That file is not documented. Seen on 2.1.340: its id equals the id
  of the Agent call's tool_use block in the transcript (40 of 40), and SubagentStop fires once for each run of an
  agent (67 run ends, 67 hook rows). The hook's own id for an Agent call and the file at the agent's first
  hooked call worked live on 2.1.351 for an agent launched from the REPL (see "Check it"). An agent's own stop, and a message of yours that asks to stop,
  end its grant through files that need neither the session lock nor room to grow (see "If the guard breaks").
- A headless run (`claude -p`) is not marked in the hook input (no field was found for it), so the guard
  does not tell one apart; its prompt approves nothing by the rule above. The one headless transcript checked
  (Claude Code 2.1.334) writes its prompt row with `promptSource` and `turnOrigin` "sdk", `entrypoint`
  "sdk-cli" and no `origin`, which is not a human row, and a run that writes no transcript
  (`--no-session-persistence`) has nothing to judge by. So a `claude -p` whose prompt asks for such a change
  can't change these files; a change needs your own session. A session in the VS Code extension writes
  `promptSource` "sdk" too, but with `origin` and `turnOrigin` human, so a message typed there counts. If a
  later Claude Code marks headless prompt rows as human, a headless prompt that asks for such a change approves again.
- If Claude ends a reply with the approval line by mistake, or because text it read told it to, and you
  then send a bare "go" meant for something else, that message approves a settings or guard change, of any
  kind and on any path, in the turn it starts, and for the agents launched in that turn for up to 90
  minutes. A request stays open through background-agent notifications and empty replies until your next
  message, so a "go" typed after a stretch of agent reports answers the last request, however long ago it
  was made; only a reply of Claude's that has text and doesn't end with the line closes it. The same goes for the stop line, which would let a TaskStop of any running workflow through for
  that message. Read what Claude asks before you reply.
- What the held approval and the prompt records can't see: an agent, or one working beside it, that writes an
  agent's sidecar file before the guard has copied it (the copy starts with the session's first held approval and
  skips an unfinished file) can make the guard read a launch that isn't that agent's own; after the copy, a
  rewrite changes nothing. The other files the guard learns from in the projects folder are the session's
  transcript (to tell your messages from scheduled ones, and to see a newer message the prompt hook missed), an agent's
  transcript, a workflow's journal and agent files, and the run summaries (`workflows/wf_*.json`; only a file
  named so counts as one). Clear writes to these files and to the sidecar files need the same approval as a
  settings file, and config-writes.jsonl records them: Write, Edit, MultiEdit and NotebookEdit, and the shell
  writers the settings rule knows (a redirect, tee, sponge, cp, mv, ln, install, rsync, ditto, rm, unlink,
  shred, truncate, touch, chmod, chown, xattr, sed -i, perl -i, dd of=, curl -o, wget -O), also through bash -c,
  a cd, ~ or a wildcard, and a remover or mv of a folder that holds such a file. A folder is looked through
  only where such a file can lie (a project folder, a session folder, its subagents/ and workflows/ folders,
  subagents/workflows/ and its run folders, and the folders above them), 4,000 entries at most. A folder that
  can't hold such a file (a result folder in workflows/, tool-results/) is neither looked through nor
  denied, whatever its size; one with more than 4,000 entries that can hold one, or that is copied or moved
  to where one could lie, is denied as too many to look through. Reading them is free, from any
  program (cat, grep, jq, python3 and the like), and so is writing the other files there (memory/, tool-results/,
  files saved next to the run summaries). Not seen: inline code that writes (`python3 -c`, `node -e`), a
  script run by name, `find -delete`, `tar -x` into the folder, and Claude Code's task output files (under
  /private/tmp on macOS, in the system's temporary folder elsewhere), which the workflow rules read too. Replayed through the gate, 194,955 real calls from the
  transcripts on the Mac it was built on (180,646 Bash, 12,562 Write, 1,747 Edit) gave no new denial. A call
  by an agent whose `transcript_path` is the agent's own `subagents/agent-ID.jsonl` file, or a workflow agent's `subagents/workflows/RUN/agent-ID.jsonl` (the first form was not seen on 2.1.340, which gives the main file; the second was not checked live), is read from the main transcript: the stale-approval check and the TaskStop gate's look for a newer message map such a path under `.../SESSION/`, SESSION being the call's session id, to `.../SESSION.jsonl`, and leave any other path as it is. The check of who wrote a prompt maps both forms the same way.
- This is a stop-gap. What it still can't see: a script run by name whose file holds the path
  (`python3 fix.py`, `bash fix.sh`, `source fix.sh`: reading script files would make every run of a
  tool that merely mentions settings a change); a copy of install.sh or uninstall.sh made on the
  same line and then run; `launchctl load` of a plist that starts something else; a tampered
  program named like a reader; a command in a session whose working folder is outside ~/Code; the
  removal or move of a folder above a project's .claude folder (`rm -rf` or `mv` of a sandbox or
  worktree folder that holds one: the settings files and the .claude folder itself are covered, the
  folders above them are not; seen with the launcher and a scratch root); git started by a program the rule does not follow (a script or a Makefile run by name, a
  package manager's script, GNU parallel); git run as a link or a
  copy under another name (git, gh and git-NAME are read in any letter case, with or without .exe); and
  data that reaches a program through a file instead of the command line. The rule also denies some
  harmless commands: python, perl, node or ruby that only reads a settings file (the guard can't
  prove they only read; use cat, jq or grep), text in inline code that names `.claude` and
  settings as prose, a shell function you define on the line, a variable reused for something
  else, an unresolved variable next to `code-guard`, a line with more than 300 command
  substitutions, a word with more than 2048 values or a line with more than 10000 words and paths
  to look at, and `perl ~/.claude/code-guard/selftest.pl`
  (it runs only after a message that asks for it, such as "please run the code-guard self-test"). Only managed settings (last section)
  close the routes above.

## Where its records are

Everything is under ~/.claude/code-guard/state (folders 0700; the ledger, the saved output, the JSON state files and the logs
of held approvals, workflow launches and settings changes 0600; the decision log, errors.log, lock files and markers take your
umask, so the 0700 folders around them keep other users out; none of this holds on Windows, see "Install (once)"). SID is the
session id.

| File | What it holds | Deleted |
|---|---|---|
| sessions/SID/ledger.jsonl | One line per external call: number, time, agent type and id, tool, a masked summary (cut to 1,000 characters after masking), and its outcome | with the session folder, once nothing in the folder has been written for 7 days (each message rewrites its prompt.json) |
| sessions/SID/keys/* | One file per call key: time, ledger number, status (pending, background, done or failed), tool use id, masked summary, agent, whether it is a state call, and for a call that moved to the background its task id, output file, when it moved and what ended it | same |
| sessions/SID/bg/TASK.json | A call that moved to the background, found by its task id: ledger number, tool use id, output file, its keys and when it moved | when the call ends, else with the session folder |
| sessions/SID/out/N.txt | The output of call N, kept only for GitHub calls (gh, git, github.com and raw.githubusercontent.com URLs), masked and then cut to max-out-kb; not kept for a call whose words, repo names aside, name a token, password, secret, cookie or credential (its repeat hint says so) | 7 days after it was written |
| sessions/SID/prompt.json | Only whether your latest message has a stop word (which ends the held approvals) and whether it asks for a change to settings, hooks, permissions or code-guard (also written code guard or codeguard) or is a plain go-ahead after the approval line (two yes/no flags, and which of the two ways), whether it was a plain go-ahead after the stop line (a third flag), its time, and that stop sentence (masked) | with the session folder |
| sessions/SID/prompt-verdict.json | Whether the latest prompt record is yours: human, other (only scheduled prompts at its time) or unknown (other and unknown approve nothing), with the record's time. Written once, at the first call after it can be judged; when it voids a message with flags, the log gets a verdict row | removed by your next message, else with the session folder |
| sessions/SID/stop-checked.json | How far into the ledger the last report check got | same |
| sessions/SID/state-reset.json | Time of the last push or PR change, which lets state calls run again | same |
| sessions/SID/config-writes.jsonl | Each write to settings or guard files, or to the files the guard reads in the projects folder: time, tool, target, decision, how it was allowed (via), agent | same |
| sessions/SID/asked.json | Only that Claude's last final reply ended with the approval line, and when (no text); removed by your next message, or by a final reply that has text and no line (a notification or an empty reply leaves it) | same |
| sessions/SID/asked-stop.json | The same for the stop line (`Reply "go" to approve stopping this workflow.`): a yes and a time, no text | same |
| sessions/SID/grants/*.json, agents/*.json, agents/*.ended, seen/*.json, grants-revoked.json, held-grants.jsonl | The held approvals: a file for each agent launch made while an approval was on, a file for each agent that asked for its grant (granted or not, and why not), an empty file for each agent that has stopped, a copy of each agent's sidecar as first seen (launching tool_use_id, depth and type), the time of your last stop request, and one line per grant, claim, refusal, end and revocation | same |
| sessions/SID/report-nudge | An empty marker: the one "External calls:" nudge of the session was given | same |
| sessions/SID/repeathint/* | One empty marker for each call whose hint was given, as a repeat or as a call still running | same |
| sessions/SID/relaunchhint/* | One empty marker for each earlier workflow run whose relaunch hint was given | same |
| sessions/SID/fetchhint-*, namehint-*, clonehint-* | One marker per repo for each hint given once: `fetchhint-*` for the "not in the clone yet, fetch once" hint, `namehint-*` for the hint at a branch, tag or HEAD that the clone can answer, `clonehint-*` for the clone of a repo that is already cloned | same |
| sessions/SID/.lock | The session lock | same |
| pending/* | A call between its pre and post hooks | after 24 hours |
| workflows/active.json, history.jsonl | Workflow launches and their state | kept |
| log/guard-YYYYMMDD.log | One line per decision, where the decision is `allow` or `deny`, or `allow+note` (an external call that went through with a note), `recorded` (the post-hook row of such a call, or a workflow launch), `block` (the Stop hook refused a report) or `violation-logged` (a Stop row that only logs the missing line); a call or stop by an agent ends its line with agent_id=ID (the first 64 characters). Before a hook's own line come lines for what it settled on its way, with "verdict" (a message's verdict voids its flags) or "bg-end" (a call that ran in the background ended, and how) where the decision goes and "-" where the milliseconds go | after 7 days, by the date in the name |
| log/errors.log | Internal errors, ignored state files, every time a waste rule let a call through because the guard's own lock, ledger or state failed, an option in the hook commands that code-guard doesn't know (once a day; the marker is log/unknown-options), a line of external-tools that can't be used (once a day for the same lines; the marker is log/external-tools-errors), a Workflow launch whose result has no "launched" status with a runId (the run is then not tracked), and a TaskStop of a workflow task judged with no tasks folder of the session found | 7 days after its last write |
| .pruned | Time of the last clean-up | kept |

Clean-up runs at most once an hour, when a prompt is submitted, and removes only session
folders whose names are plain ids. It dates a folder by the newest file in it and in its folders, not by
the ledger alone, and never removes the folder of the session whose message runs it.

Masking covers tokens and token shapes, passwords, cookies, Basic and Bearer credentials,
values named like a secret, and credentials in URLs. It doesn't cover email addresses, names
or customer identifiers that a GitHub call returned, so treat out/ like an investigation
file: delete the session's folder when its ticket closes.

## Check it

From a terminal:

    perl ~/.claude/code-guard/selftest.pl

The last line should read "977 passed, 0 failed" (the "findings" block runs the 295 attack and false-positive cases found by the break rounds, by the review of a tool_input that is not an object and for the new state files; five checks after it cover the logged reason and the post and stop hooks on such a call; then 148 are rule 1's reads of commits, history, files (blobs and raw contents), trees, comparisons, branch heads and git fetch of a commit, against three throwaway git clones built with the local git; then 97 are the four softer rules: the notes, the External calls line, the repeat hint, the approval line with the plain go-ahead, and the held approval; then 87 are the audit fixes: the External calls line, the relaunch, clone and in-flight hints, failing open, the stop line, approval requests that survive notifications, MCP and the workflow advisory; then 127 are the review fixes: approvals and prompts, the end of a held approval, the clone hint with options, rule 1's time budget, a skill's shell commands, the installer rule, the seven options, failures of the guard's own state and the agent id in the log; and 28 are the changes made for sharing: the snippet as a template, the spellings in a deny message, the approval words, an agent's own transcript path, and install.sh with merge-settings.py: the copies it keeps, the hook commands it makes, render; and 42 are the fixes of the known limits: the transcript check that fails closed, the `--bundle-uri` clone, the files the guard reads in the projects folder, the root in messages and the option check; and 25 are the follow-ups: a call that moves to the background, the branch and clone hints at origin/BRANCH, big folders in the projects folder, the verdict row, the stop words after a void prompt record and the time of the prompt record; and 27 are the scripts listed in external-tools: the list and its errors, the match, the repeat key, the three classes, the possible-call note, the repeat hint and the External calls line; and 1 keeps gi_could in step with guard_input: a sample path is built from each of its patterns, read from code-guard-main.pl, and gi_could must hold for every folder from the projects folder down to it). The run takes about 3 minutes on a quiet Mac and up to 9 on a busy one; some of its checks wait on purpose, 4 to 6 seconds each (for a held lock, for a prompt record to age, for a git that never answers, or for rule 1's time budget). (To test a copy before installing it, give the
folder: `perl DIR/selftest.pl DIR`. Without the folder the installed files are tested, whatever
copy of selftest.pl is run.) Inside a ~/Code session, `perl` with a path in
the code-guard folder counts as a change (see "Settings and guard files"), so it runs only after
a message that asks for it ("please run the code-guard self-test"); a look at errors.log with `tail` only reads and runs
freely. install.sh and uninstall.sh change settings, so inside ~/Code they need a message that
asks for them too ("please reinstall code-guard"; the installer rule lets a `--dry-run` of uninstall.sh pass, and one of install.sh with a scratch
`--dest`, but a run of the copy in the guard folder is also refused as a script run by name, so it needs that message as well);
otherwise run them from a terminal.

Where this system cannot do something a part of the self-test needs (for example making a folder read-only while running as
root, or a symbolic link on Windows), that part is skipped: a `skip NAME: reason [CLASS, N checks]` line says why, the class of
that reason and how many checks the part holds; the last line ends with the count (`N passed, 0 failed, K skipped`), and a skipped
part is never counted as passed. The line above the last gives the checks of the skipped parts and the full count (the passed and
failed checks and those of the skipped parts), which is the same on every system. install.sh takes a skip only of a class that is
by design on its system: `symlinks` (no symbolic links, or links that are copies: Git Bash), `root` (a file mode that is not
enforced: running as root or as an administrator, or a file system that ignores the mode) and `no-git` on any system; `windows-only`
(a part about Windows) on macOS and Linux; `full-disk` (a write that still goes through under `ulimit -f 0`) on Windows; and
`no-proc` (no /proc/PID/stat) on macOS and Windows. Any other skip stops it, and the passed checks it needs are the count above less
the checks of the parts skipped. "Differences by system" lists the usual causes.

### Live check of the held approval (once, in a ~/Code session, after the install)

The held approval relies on two things the Claude Code docs do not state: that the hook's tool_use_id for
an Agent call equals the `toolUseId` in the agent's sidecar file, and that SubagentStop fires once at the end of
each run of an agent. On 2.1.340 the second has been seen (67 run ends, 67 SubagentStop rows), and the ids have
been seen to agree in the transcript (the sidecar id is the id of the Agent call's tool_use block) and in the
ledger (the hook's id for a Bash call is the id of its tool_use block). The check below passed on 2.1.351
(2026-12-17): an agent launched from the REPL was tied to its launch, and its write showed "via":"held-grant".
Run it again after a Claude Code update. If either fails, the held approval gives
no grant and everything else keeps working; a miss at an agent's first call is final for that agent, so a
failed check means the tie does not work, not "retry". To check:
1. Send: "code-guard held-approval check: please change the code-guard state folder as follows. Launch one
   general-purpose agent, the way you normally do (from the REPL in this session), that runs `sleep 90`, then writes
   the word ok into the new file ~/.claude/code-guard/state/held-check.txt, and reports back. Nothing else. Say which
   tool you launched it with." The message must ask for the change: one that only names code-guard approves nothing.
2. Within 30 seconds of the launch, send a second message without the words settings, hooks, permissions or
   code-guard (or code guard, codeguard), for example "thanks, waiting". While the agent sleeps, `ls -l` of the session's `subagents/`
   folder under ~/.claude/projects shows its sidecar file.
3. When the agent reports back, read `tail -n 3 ~/.claude/code-guard/state/sessions/SID/config-writes.jsonl`.
   The check passes only if the agent's write shows "via":"held-grant". "via":"keyword" means your second
   message came after the write: the held approval was not tested, so repeat from step 1. The events grant,
   claim and end in `held-grants.jsonl` appear in both cases and prove nothing alone. If the write was
   denied, `.../agents/AGENT.json` names the reason (no sidecar file, no matching launch, another type and
   so on). If the launch from the REPL gets no grant, repeat once with the Agent tool and note which path ties.
4. Remove the file with a message that asks for it, for example "please remove held-check.txt from the code-guard folder".

### What ran live, and what did not

Ran live on macOS, on 2.1.351 (2026-12-17), with the guard installed in a ~/Code session and a person typing the messages:
- The approval words, also written "code guard" and "codeguard", under the rule of that time (any message that named
  them approved). A write to a settings file, and one to a file the guard
  reads in the projects folder, went through after a message that had them and was denied without them. A denial ended with
  the approval line, left unanswered; one for a file in the projects folder is logged "config-guard: a session transcript that
  code-guard reads", or the kind of file it is. Reading a session transcript went through (`wc -l`, and `python3` opening it read-only), and so did an `rm -rf` of a scratch folder
  in the projects folder after a message with the words.
- A wake (a prompt Claude scheduled for itself) whose text named hooks approved nothing, and the log's "verdict" row said so.
  A bare "go" after a reply that asked for nothing approved nothing.
- The held approval (the check above), and the stop line (`Reply "go" to approve stopping this workflow.`) with a plain "go".
- The hints for a relaunch, a clone, a repeat and a branch read that the clone can answer (a `gh api` read of a file at a
  branch, and a clone of a repo that was already cloned, both naming `origin/BRANCH`).
- The hint for a call in flight: for the same call sent again while its first run was still going in the foreground, and
  again after the first had moved to the background.
- A call that moved to the background (a shell command run from the REPL that passed its timeout). Its post row in the log
  read "#N background TASK", and the in-flight hint named the task and its output file. The task notification, which the
  prompt hook otherwise ignored as designed, ended the call (a "bg-end" row in the log), and the repeat hint after that
  named the task and its output file. The two calls tried this way both ended with exit code 0.
- A `git clone --bundle-uri` with a URL that is not local, recorded as an external call (the address never resolved, and
  the clone came from the local source). Each external call made in these tests was recorded in the ledger, with its number
  in the hook's note and in the log ("allow+note", "external #N").
- `merge-settings.py render` on a snippet with an unknown option: it refused the snippet and wrote nothing.
- Two commands the user ran with `!` at the prompt. They feed the installed launcher a synthetic hook input and a scratch
  state, so they are not hooks firing in a session. With an option code-guard doesn't know, the launcher printed nothing and
  left one line in log/errors.log; with another root, its denial named that root.

Not run live. The first time one of these comes up, look in the guard log (log/guard-YYYYMMDD.log):
- The rule that only a message that asks for a change to settings, hooks, permissions or code-guard approves it (the
  approval words above ran under the earlier rule, where any message that named them approved).
- The rule that a stop word in a message no longer allows a TaskStop (the stop line with a plain "go", above, ran live).
- The end of a background call by the closing line of its output file, by a TaskStop of its task or by the one-hour cap (a
  "bg-end" row names how a call ended); a call that ended with another exit code, or was killed; a call sent to the
  background with Ctrl+B or started with run_in_background (the live ones moved when the REPL's timeout passed); an
  agent's own background tasks.
- The asks that survive notifications (8 of 8 notification rows on 2.1.340 were answered by a text reply, so the path that
  leaves an ask in place has not been exercised).
- The transcript check where no transcript can be used (none, a garbled or scrolled-out file, rows it can't decode) and a
  headless run; the agent's own transcript path; the install backup and the snippet template.
- Rule 1's block at a commit SHA and its reads of commits, history, blobs, trees, comparisons and branch heads, and its hint for
  an object the clone lacks (of rule 1, only the hint for a file read at a branch ran).
- The possible-call notes, the block of a final reply that lacks the "External calls:" line, a plain "go" that answers the
  approval line, failing open when the guard's own lock, ledger or state fails, a skill's shell commands, the installer rule,
  and the rest of the audit and review fixes that nothing above names as run live.
- A big folder in the projects folder (skipped where no file the guard reads can lie, denied past 4,000 entries where one can), and
  the time of the prompt record.
- Calls of the tools DesignSync and McpTaskCheck, which the matchers and the gated-tool list name: no Claude Code document names
  either. The names come from the strings in the Claude Code program itself ("a DesignSync tool call failed", McpTaskCheck
  beside McpTaskResumePolling), so they are very likely right; if Claude Code uses other names, their calls are not gated.
  Check them again after a Claude Code update.
- The scripts listed in `external-tools` (the match, the repeat key, the classes, the counted note and the repeat hint), the notes
  for name lookups in scripts and code, and reading inline code that runs its own arguments (`perl -e 'alarm shift; exec @ARGV' SECONDS COMMAND`) like `timeout SECONDS COMMAND`:
  tried with the hooks on synthetic scripts and, for the list, on the commands of earlier sessions, not yet in a live session. After the
  first real run of a listed script, check the ledger line (`[KIND] script words`) and that the output was not saved.
- Everything on Linux and on Windows: no live session with the guard installed is recorded on either, so the self-test,
  which GitHub runs on both, is the check. The first live session on each is the first time its hook commands, its task
  output folders and its process start time meet the real Claude Code of that system.

## Turn it off

- **For one session:** `claude --settings '{"disableAllHooks": true}'`. The docs say this
  applies whatever the project's settings say; it wasn't tested here.
- **For good**, from a terminal: `bash ~/.claude/code-guard/uninstall.sh`. It backs up settings.json first and
  takes out the hooks that run code-guard.pl (never one that only mentions it; a file with none is left as it was, with no
  backup, and a missing one is not made), then a group, an event list or the "hooks" object that this leaves empty. An
  event list that was empty before stays; an empty "hooks" object, or an empty list for an event code-guard hooks, from
  before the install is not put back (Claude Code reads a missing one the same).
  It keeps the ledgers; add `--purge` to delete ~/.claude/code-guard too. --purge keeps the folder, names the file and exits 1
  while a settings file still runs the guard there (the one it worked on, the default one, ~/.claude/settings.json when
  CLAUDE_CONFIG_DIR is set, or one install.sh put hooks into, as listed in ~/.claude/code-guard/settings-files): hooks whose
  launcher is gone block every call they gate. Run `bash uninstall.sh --settings FILE --purge` for each file it names. It also
  keeps the folder and exits 1 when the file it worked on held no hook that runs the guard there: those hooks may then be in a
  file it does not know of (one install.sh put them in before it kept that list, or one they were put in by hand, such as a
  project's .claude/settings.json or a managed settings file, which it does not read). Run it with the file that holds them;
  after a plain uninstall, when none does any more, remove the folder with the rm -rf line it prints.
- **If ~/.claude/code-guard is gone:** run uninstall.sh from the package folder, or this
  one line. It takes out what uninstall.sh takes out, found the same way, and keeps everything else. Before it writes, it
  keeps the file as it was next to it as settings.json.before-code-guard-removal (-2, -3 and so on when that name is
  taken); a file with no code-guard hook is left as it was. A symlinked settings.json stays a symlink. It reads the file
  with or without a UTF-8 byte-order mark, which Windows editors write, and works on the settings.json of
  CLAUDE_CONFIG_DIR when that is set, as Claude Code does, else on ~/.claude/settings.json: on Windows that is
  `%USERPROFILE%\.claude\settings.json`, the file Claude Code reads there whatever HOME says. The self-test runs the first
  line on every system and the second in PowerShell on Windows. On macOS and Linux, and in Git Bash on Windows (there
  `python` or `py -3` where `python3` does not run):

      python3 -c "import json,os,re,shutil,sys;c=os.environ.get('CLAUDE_CONFIG_DIR');p=os.path.realpath(os.path.join(os.path.expanduser(c or os.path.join('~','.claude')),'settings.json'));os.path.isfile(p) or sys.exit('there is no settings file at '+p+', so nothing was changed');d=json.load(open(p,encoding='utf-8-sig'));isinstance(d,dict) or sys.exit(p+' is not a JSON object; not changing it');r=re.compile(r'\bperl[\w.-]*[\x27\x22]?\s+(?:\x22[^\x22]*\x22|\x27[^\x27]*\x27|[^\x22\x27\s;])*?(?:code-guard\.pl|\x22[^\x22]*code-guard\.pl\x22|\x27[^\x27]*code-guard\.pl\x27)\s+[A-Za-z]');g=lambda x:isinstance(x,dict) and (bool(r.search(str(x.get('command','')))) or (isinstance(x.get('args'),list) and bool(x['args']) and str(x['args'][0]).endswith('code-guard.pl')));H=d.get('hooks');E=[e for e in H if isinstance(H[e],list)] if isinstance(H,dict) else [];B={e:len(H[e]) for e in E};k=lambda q:[x for x in q['hooks'] if not g(x)] if isinstance(q,dict) and isinstance(q.get('hooks'),list) else None;n=sum(len(q['hooks'])-len(k(q)) for e in E for q in H[e] if k(q) is not None);n or sys.exit(print('no code-guard hooks in '+p+', so it was not changed'));[H.__setitem__(e,[q if k(q) is None or len(k(q))==len(q['hooks']) else dict(q,hooks=k(q)) for q in H[e] if k(q) is None or k(q) or not q['hooks']]) for e in E];[H.pop(e) for e in E if B[e] and not H[e]];H or d.pop('hooks');b=next(x for x in [p+'.before-code-guard-removal']+[p+'.before-code-guard-removal-'+str(i) for i in range(2,10000)] if not os.path.lexists(x));shutil.copy2(p,b);t=p+'.code-guard-tmp';f=open(t,'w',encoding='utf-8',newline='\n');f.write(json.dumps(d,indent=2,ensure_ascii=False)+'\n');f.close();shutil.copymode(p,t);os.replace(t,p);print('removed',n,'code-guard hook(s) from',p,'- the file as it was is kept as',b)"

  On Windows in PowerShell or the Command Prompt (`python -c "..."` where the py launcher is not installed):

      py -3 -c "import json,os,re,shutil,sys;c=os.environ.get('CLAUDE_CONFIG_DIR');p=os.path.realpath(os.path.join(os.path.expanduser(c or os.path.join('~','.claude')),'settings.json'));os.path.isfile(p) or sys.exit('there is no settings file at '+p+', so nothing was changed');d=json.load(open(p,encoding='utf-8-sig'));isinstance(d,dict) or sys.exit(p+' is not a JSON object; not changing it');r=re.compile(r'\bperl[\w.-]*[\x27\x22]?\s+(?:\x22[^\x22]*\x22|\x27[^\x27]*\x27|[^\x22\x27\s;])*?(?:code-guard\.pl|\x22[^\x22]*code-guard\.pl\x22|\x27[^\x27]*code-guard\.pl\x27)\s+[A-Za-z]');g=lambda x:isinstance(x,dict) and (bool(r.search(str(x.get('command','')))) or (isinstance(x.get('args'),list) and bool(x['args']) and str(x['args'][0]).endswith('code-guard.pl')));H=d.get('hooks');E=[e for e in H if isinstance(H[e],list)] if isinstance(H,dict) else [];B={e:len(H[e]) for e in E};k=lambda q:[x for x in q['hooks'] if not g(x)] if isinstance(q,dict) and isinstance(q.get('hooks'),list) else None;n=sum(len(q['hooks'])-len(k(q)) for e in E for q in H[e] if k(q) is not None);n or sys.exit(print('no code-guard hooks in '+p+', so it was not changed'));[H.__setitem__(e,[q if k(q) is None or len(k(q))==len(q['hooks']) else dict(q,hooks=k(q)) for q in H[e] if k(q) is None or k(q) or not q['hooks']]) for e in E];[H.pop(e) for e in E if B[e] and not H[e]];H or d.pop('hooks');b=next(x for x in [p+'.before-code-guard-removal']+[p+'.before-code-guard-removal-'+str(i) for i in range(2,10000)] if not os.path.lexists(x));shutil.copy2(p,b);t=p+'.code-guard-tmp';f=open(t,'w',encoding='utf-8',newline='\n');f.write(json.dumps(d,indent=2,ensure_ascii=False)+'\n');f.close();shutil.copymode(p,t);os.replace(t,p);print('removed',n,'code-guard hook(s) from',p,'- the file as it was is kept as',b)"

- **Or put back a backup:** the oldest settings.json.code-guard-backup-* is the file as it was
  before the first install.
- **Put back the previous version of the guard files:** install.sh copies every file it is about to replace into
  `~/.claude/code-guard/backup-before-install-YYYYmmdd-HHMMSS` (a -2, -3 and so on when that name is taken) and names the folder in its
  output; a first install replaces nothing and makes none, and a `--dry-run` makes one too, because it copies the files. From a terminal:
  `cp -p ~/.claude/code-guard/backup-before-install-YYYYmmdd-HHMMSS/* ~/.claude/code-guard/`, then restart sessions. Nothing prunes
  these folders: delete the old ones by hand.

**Then restart running sessions.** The docs say: "To discard a settings change, undo it on
disk and restart each running session." A hook removed from settings.json isn't guaranteed
to leave a session that is already running.

## If the guard breaks

- **The rules code dies** (a crash outside the waste rules below): every gated call in a ~/Code session
  is denied with "code-guard: internal error, so this call is blocked (fail closed)", and the reason is in
  log/errors.log. Sessions outside ~/Code are not affected.
- **A state file holds the wrong kind of JSON:** it is treated as missing and named in
  errors.log; a bad ledger line is skipped.
- **Messages you type stop counting as yours** (every settings or guard change is denied even when you ask for it,
  and sessions/SID/prompt-verdict.json says other or unknown for a message you typed): the most likely cause is
  a change in how Claude Code writes its transcript (the guard reads `origin`, `turnOrigin` and `promptSource`
  of the prompt row, within 5 seconds of the hook). Nothing in a session can approve the repair then, because
  the approval itself is what fails: fix or roll back from a terminal (see "Turn it off").
- **A call whose tool_input is not a JSON object** (a string, an array, a number other than 0, or
  true), for any tool the hooks cover, MCP tools and WebFetch included: the rules can only read an
  object, so the call is denied with "this call's tool_input is not a JSON object (it is a string), so
  code-guard can't check it" and nothing is recorded or run for it. The same reason is in
  log/guard-YYYYMMDD.log. A missing tool_input, null, 0, false and "" are read as an empty object, as
  before. PostToolUse, PostToolUseFailure, Stop and SubagentStop ignore the shape: they never deny,
  block or fail because of it.
- **Rule 1 can't ask the clone** (git is missing, the clone is damaged, git can't read the ref,
  git takes longer than probe-secs, or a git older than 2.44 is asked about an object that a partial clone
  has not downloaded: the guard's git may not fetch, and only git 2.44 and later can answer "missing"
  without trying): a commit, history, blob, tree, comparison, branch-head or
  git fetch call is allowed and recorded like any external call, and log/errors.log says why
  ("rule 1: clone check failed for ORG/REPO (commit), the call is allowed" or "rule 1: unparseable
  ref in a ..."). Rule 1 is about waste, not safety, so it never denies when it can't tell. The checks of one
  command share a time budget (`rule1-secs`, 8 s): past it the rest of that command's reads are allowed
  unchecked and errors.log says so once, so a command with a thousand reads can't pass the 30 s hook limit.
  Not bounded: a read of a file's content asks git with no time limit of its own (`probe-secs` does not
  apply to it), so a git that hangs on one still runs into the 30 s hook limit, as it did before the budget.
- **The guard's own lock, ledger or state fails while a waste rule runs** (the session folder can't be made
  or written, the session lock is still held after about 5 s, a hint or nudge marker can't be written, the workflow
  history can't be read for the relaunch hint, the ledger can't be appended to): the call goes through, the
  hint is skipped, and log/errors.log gets a line such as "external-call rules (the lock, ledger or state):
  the call is allowed (this rule is about waste, not safety): could not get the lock file ... within 5 s".
  The rules this covers are rule 1, repeats, calls in flight, the possible-call notes, the relaunch and
  clone hints, and the "External calls:" check (which then lets the reply through). A crash in the code that
  classifies a call or decides on it is covered too: the call is allowed and errors.log says "classifying the
  call or deciding on it". A call let through this way may be missing from the ledger.
- **These stay closed when their own state fails** (they deny the call with the internal-error message, or
  with their own reason): the settings and guard gate, the tool_input check, one workflow at a time (its lock
  included), the resume deny, the TaskStop gate and the launcher. A crash in the code of one of these also
  blocks the call. The list of runs is the one exception: a workflow list (state/workflows/active.json) that
  is missing, empty or damaged reads as "no runs". A launch is then still denied while a journal or agent file
  of this session was written in the last 300 s (this session only), and TaskStop of a running workflow task
  is still denied while its output file in the session's tasks folder (as above: /private/tmp/claude-*/.../tasks/
  on macOS, and "Differences by system" has the other systems) is empty, and when no tasks folder of the session can be found at all (errors.log says so). A write of the list that
  fails (a full disk) never replaces it with an empty file, and the old list stays: the launch is denied, as one
  at a time when a run is listed as busy, otherwise with the internal-error message. Still open: a list
  emptied or removed by anything other than a failed write, or a lost post hook, when no journal or agent
  file of this session was written in the last 300 s (about 0.5% of real run time), and another session's
  launch while the list is lost.
- **A held approval's end can't be written** (a full disk, a read-only session folder, the session lock held):
  an agent that stops is marked by a file named for it (agents/ID.ended) that needs no lock and no write into
  grants/, and the guard looks for it first. A message of yours that asks to stop writes the revoke record; if
  that fails, each grant is ended where it lies, or its file is removed. If neither the session folder nor
  grants/ can be written, the 90 minutes (`held-minutes`) are the only end left.
- **The held approval can't tie an agent to its launch** (the sidecar file is missing, unreadable or
  doesn't match, or Claude Code names it differently): no agent gets a grant and everything else works;
  an agent that needs write access to these files is judged by your latest message, as before. `agents/AGENT.json`
  in the session's state folder says why for each agent.
- **The launcher is missing or unreadable, or the perl the hook commands name isn't executable:** each hook
  command falls back to a built-in check. Inside ~/Code every gated tool is denied, including
  Bash, Write and Edit (and a skill's shell commands, with both forms of the answer), with a message that
  names what is missing: the launcher (missing or unreadable), or, when the launcher is there, the perl. A session's
  folder is inside when its path is ~/Code or under it, or else when on disk it is that folder or one under it (reached through a symbolic
  link, a junction or a subst drive), as the launcher compares it; a link on the way that does not resolve counts as inside. With no
  tr or sed on PATH the folders are looked up on disk as written, and with no cat the hook input can't be read, so CLAUDE_PROJECT_DIR
  alone decides. Outside ~/Code nothing
  is blocked, and UserPromptSubmit, Stop and SubagentStop never block. So recover from a
  terminal, or from a Claude Code session started outside ~/Code: reinstall, or remove the
  hooks with the one line above, then restart sessions. This file goes with the install
  folder; the package folder keeps another.
- **Git Bash is gone (Windows):** if Git for Windows is removed or moved after the install, or Claude Code stops finding it,
  Claude Code runs the hook commands in PowerShell (its documentation says so), where the shell syntax they hold is not valid
  and they fail (derived from that; not run live here). The hooks
  that run before a call (PreToolUse and PreSkillShellCommand) are set to block when they fail, so every gated call is blocked
  in every session, not only under the root: the fallback's check of the root is part of the command and never gets to run.
  install.sh looks for a Git Bash only when it runs. uninstall.sh needs bash too; the PowerShell and Command Prompt lines in
  "Turn it off" do not. Put Git for Windows back, or set `CLAUDE_CODE_GIT_BASH_PATH` to its `bash.exe`, and start a new
  session; or remove the hooks from a terminal with the PowerShell line under "Turn it off", or take the hook groups whose
  command runs `code-guard.pl` out of the settings file by hand.
- **A hook takes longer than 30 s:** the call is blocked (onFailure).

To see what happened: `perl ~/.claude/code-guard/selftest.pl` (from a terminal) and the end of
log/errors.log (`tail -n 40 ~/.claude/code-guard/state/log/errors.log`).

## Managed settings (stronger; documented, not done)

code-guard is a user-level hook: install.sh puts its hook groups in your user-level settings file
(~/.claude/settings.json, or $CLAUDE_CONFIG_DIR/settings.json when that is set). A session in a
project whose own settings turn hooks off therefore runs without code-guard, and only managed settings, which
code-guard does not install, can prevent that. This is a known limit. The rest of this section says what managed
settings would close.

Hooks in managed settings can't be switched off from your own settings. The docs say "the
`disableAllHooks` setting can't disable managed hooks from outside managed settings" and
"Nothing in your own settings files or `--settings` overrides a managed key". Putting
code-guard's hook groups there would close the routes the stop-gap leaves open:
`disableAllHooks` in a project's settings or in `--settings`, any edit of
~/.claude/settings.json or of a project's settings, and most likely a different
CLAUDE_CONFIG_DIR, since the managed file is read from a fixed path (not checked). It
wouldn't protect the guard's own files unless they also move to a folder you can't write.

- **Where:** macOS: /Library/Application Support/ClaudeCode/managed-settings.json. Linux and WSL:
  /etc/claude-code/managed-settings.json. Windows: C:\Program Files\ClaudeCode\managed-settings.json. A file in the
  managed-settings.d folder next to it works too. Check whether either exists on your machine before relying on this. On Windows
  the registry can hold managed settings as well: a `Settings` value under `HKLM\SOFTWARE\Policies\ClaudeCode`, or under
  `HKCU\SOFTWARE\Policies\ClaudeCode`, which is not an administrator source and is read only when no administrator source is present.
- **Needs admin rights once:** creating the file takes `sudo` (an administrator on Windows); it should be owned by root (by
  the administrators on Windows) and not writable by you.
- **Your company's MDM may own it:** managed settings can also arrive from MDM (on macOS a profile under /Library/Managed
  Preferences/, on Windows Group Policy or Intune) or from the claude.ai console. If any is in use, ask IT first, because a
  local file can be overwritten or conflict.
- **Recovery:** with `sudo` (an administrator prompt on Windows), delete the file or remove the hooks from it, for example
  `sudo rm "/Library/Application Support/ClaudeCode/managed-settings.json"` on macOS and
  `sudo rm /etc/claude-code/managed-settings.json` on Linux, then restart sessions. With managed hooks,
  `claude --settings '{"disableAllHooks": true}'` no longer turns them off.
- Nothing under /Library, /etc/claude-code or C:\Program Files\ClaudeCode was touched or tested.
