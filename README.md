# code-guard

code-guard is a set of hooks for Claude Code on macOS. It enforces the working rules you write in a CLAUDE.md, so they hold even when the model forgets them, and it protects Claude Code's settings files and its own folder, so a session can't quietly switch it off.

A hook is a small program that Claude Code runs around a tool call, when you send a message and when it stops. They are written in Perl (core modules only). They act only in sessions that start under one folder, the **root** (default `~/Code`), and exit at once everywhere else (about 11 ms). The hooks make no network calls and send nothing anywhere.

When a rule is broken, Claude gets a message that starts with `code-guard:`, says why, and names the local alternative: the clone path with the `git` command to read it, the saved output of an earlier call, or the ledger entry. Some rules are hints: the call is refused once, says so, and the same call sent again goes through.

## What it does

External calls (rule set 1). It assumes your clones of GitHub repos sit at `ROOT/repos/github.com/ORG/REPO`.

1. **Local first.** A GitHub read that a local clone can answer (`gh`, `curl`, a github.com URL, `git fetch` of a commit) is stopped. At a commit SHA it is blocked, because a SHA never changes. At a branch, tag or HEAD it is a hint, shown once per repo per session, with the `git log` or `git show` command (a branch read as `origin/BRANCH`, where the remote had it at the last fetch) and the one `git fetch` that refreshes the clone. An object the clone lacks gets its own once-only hint: fetch it, then read it locally.
2. **No repeats.** The same call again inside its window is refused once, pointing at the saved output of the first (or saying why it was not saved): 24 hours for a content call, 10 minutes for PR and CI state (cleared at once by a push or PR change), 5 minutes while the first run is still going. A command that moved to the background counts as still going until its task ends (an hour at most), and the hint then points at the task's output file.
3. **Clone hint.** `git clone` or `gh repo clone` of a repo that is already cloned under the root is refused once per repo, with the clone's path, HEAD and last fetch, and says so when the working tree is on a local branch that is not where `origin/BRANCH` was at the last fetch.
4. **The `External calls:` line.** When a turn made real external calls, Claude's final reply is blocked once per session if it has no `External calls:` line, or says none; the block lists the calls.
5. **Ledger.** Every counted call goes into a per-session ledger, and the output of GitHub calls is saved, except a call whose words (repo names aside) name a token, password, secret, cookie or credential. A script or command that may reach the network but can't be shown to is only noted in the ledger, with no message. A script of your own that you list in `external-tools` in the guard folder is counted like a command, with its repeats told by its input files and variables (INSTALL.md, "Counting your own scripts").

Workflows (rule set 2).

6. **One at a time.** A second `Workflow` launch is refused while one runs. A launch holds the slot from the moment it is asked for; one that never starts (its permission dialog declined or cancelled, for which Claude Code sends no event) holds it until that session's next message or stop, or for 3 minutes.
7. **Stopping.** `TaskStop` of a running workflow is allowed only when your latest message asks to stop it (stop, kill, cancel, abort, terminate, halt, in any sense and not negated: "stop saying sorry" counts, "end the workflow" does not), or is a plain "go" right after Claude's stop line. `resumeFromRunId` and launches with remote isolation are always refused (a Workflow script is read as text, so a value it builds is not seen).
8. **Relaunch hint.** Launching the same script and args as an earlier run that stopped with finished agents is refused once, naming the unfinished items; from the third launch in a session within 12 hours a note reminds that a workflow must be warranted.

The guard's own safety.

9. **Settings and guard files.** A Write, Edit, Bash command or MCP tool call that would change a Claude Code settings file (yours, a project's `.claude/settings*.json` under the root, a managed one), anything in the guard folder, or a file the guard reads in Claude Code's projects folder (session transcripts, agents' sidecar files, workflow run summaries: clear writes only) is refused unless your latest message mentions *settings*, *hooks*, *permissions* or *code-guard* (also written *code guard* or *codeguard*), or is a plain go-ahead ("go", "ok", "yes") right after Claude asked with the exact last line `Reply "go" to approve this code-guard change.` Any mention counts, a negated one ("don't touch my settings") or one about another program's settings included. A command that only names such a file passes when every command that names it is a known reader (`cat`, `grep`, `jq`, `head`, `wc` and the like). A git command that rewrites the working tree (`checkout`, `switch`, `restore`, `reset --hard`, `stash`, `merge`, `rebase`, `pull` and the like) counts as a change to each such file it would rewrite: code-guard asks git which files those are before the command runs. Where it can't read that beforehand, it fails closed: in a repository that tracks such a file, a `pull` (code-guard does not fetch to see what it would bring), `gh pr checkout`, an alias or `-c` setting it does not follow, or a word it can't resolve counts as a change to every one the repository tracks, and so does a rewrite that follows another git command on the same line that moves refs or the index (`git fetch && git rebase origin/main`, `git stash && git checkout main`), since the first can change what the second reads: run the two as separate Bash commands and each is judged on its own. `git worktree add` under the root, of a commit that tracks a settings file, is refused too: it makes a new project settings file. An MCP tool's input is read the same way: a path in it is judged as a Write's (as a program that isn't a known reader, when the tool's name doesn't say it writes), and a command or code in it as Bash's. Agents Claude launches while an approval is on keep it until they stop, until a message of yours asks to stop (the words of item 7: stop, kill, cancel, abort, terminate or halt, in any sense and not negated), or until 90 minutes after the approving message (`--held-minutes`), whichever comes first. Prompts Claude schedules for itself (a wake, a cron task, a `/loop`) do not count as yours, and neither does any message that Claude Code's transcript doesn't show you typed.
10. **Fails closed where it matters.** If the launcher is missing or the rules crash, every gated tool call under the root is refused, and a pre-tool hook that runs longer than 30 seconds blocks its call. The waste rules (1 to 5 and 8) fail open instead: if the guard's own lock, ledger or state fails, the call goes through and `state/log/errors.log` says why.

The tools it gates are Bash, Monitor, PowerShell, WebFetch, WebSearch, Workflow, TaskStop, Agent, Task, SubagentHandback, RemoteTrigger, PushNotification, DesignSync, McpTaskCheck, Write, Edit, MultiEdit, NotebookEdit and every MCP tool, plus the shell commands a skill runs when it loads. INSTALL.md is the detailed reference for each rule, its limits and its files.

## What it stores

Everything is under `~/.claude/code-guard/state` (folders 0700): a ledger of each session's external calls, the saved output of GitHub calls, small state files and the decision log. The ledger, the saved output, the small JSON state files and the logs of held approvals, workflow launches and settings changes are 0600; the decision log, `errors.log`, lock files and markers are created with your umask (0644 under the usual one), so the 0700 folders around them are what keep other users out. Tokens, passwords and credentials in URLs are masked; names, email addresses and customer identifiers that a GitHub call returned are not, so treat `state/sessions/SID/out` like any investigation file and delete the session's folder when you are done with it. A session folder goes once nothing in it has been written for 7 days (each message of the session rewrites a file in it), and log files after 7 days. Nothing is sent anywhere.

## Requirements

- macOS (see "Platform" below).
- Claude Code 2.1.332 or later. The hooks use `onFailure: "block"` (from 2.1.295), and the `PreSkillShellCommand` group that guards a skill's shell commands needs 2.1.332: on an older version those commands run unguarded, and 2.1.331 opens each session with a warning dialog about the unknown event. To keep an older version from starting, set the managed setting `requiredMinimumVersion` to `"2.1.332"`. Tested on 2.1.351.
- Perl with core modules only: `/usr/bin/perl`, the system Perl (tested: 5.34.1), or else the first `perl` on PATH when you install; `/bin/bash`; `python3` for install and uninstall (tested: 3.9.6); `/usr/bin/git` for the look into a clone that rule 1 makes (tested: Apple Git 2.50.1), and for the settings rule's look at what a git command would rewrite (not yet tested on Apple Git). The look never fetches: in a partial clone (`git clone --filter=blob:none`), a file or object the clone has not downloaded reads as not in the clone.
- On Windows, Git for Windows: Claude Code runs the hook commands in its Git Bash. Without it they run in PowerShell, where they fail and block every call they gate, so `install.sh` refuses to install anywhere but in Git Bash (or with `CLAUDE_CODE_GIT_BASH_PATH` naming the `bash.exe` Claude Code is to use).
- A guard folder and a root whose paths use only letters, digits, `.`, `_`, `-` and `/` (on Windows, on a drive: `C:/Users/you/Code`): the paths go into the hook commands unquoted, and the installer refuses anything else.

## Install

Read what it will change first: it creates `~/.claude/code-guard` (mode 0700) and adds hook groups to `~/.claude/settings.json` (to `$CLAUDE_CONFIG_DIR/settings.json` when CLAUDE_CONFIG_DIR is set, the file Claude Code then reads), after saving a backup of that file. Everything else in the settings file is kept.

From a terminal, in this folder:

    bash install.sh

It reads the settings file first (one it can't read as JSON stops it with nothing changed; a UTF-8 byte-order mark is fine), checks that the Perl files compile, runs the self-test on this folder (about 3 minutes, up to 9 on a busy Mac) and stops with nothing changed if any check fails (its last line must show 0 failed and at least the passed checks INSTALL.md gives under "Check it"; a skipped check never counts as passed), copies the files into `~/.claude/code-guard`, and merges the hooks. If the guard folder already holds a version, a copy of every file about to be replaced goes into `~/.claude/code-guard/backup-before-install-YYYYmmdd-HHMMSS` first, and the output names that folder. Claude Code watches its settings files, so sessions that are already running under the root may start using the hooks at once; a new session certainly does. Check with `/hooks`: code-guard appears under PreToolUse, PreSkillShellCommand, PostToolUse, PostToolUseFailure, UserPromptSubmit, Stop and SubagentStop.

Options of `install.sh` (each takes the next word as its value, except `--dry-run`):

| Option | Default | Meaning |
|---|---|---|
| `--root DIR` | `~/Code` | The folder the guard acts in: sessions whose working folder is under it. Put your CLAUDE.md there (see below) |
| `--dest DIR` | `~/.claude/code-guard` | The guard folder |
| `--settings FILE` | `~/.claude/settings.json`, or `$CLAUDE_CONFIG_DIR/settings.json` when that is set | The settings file that gets the hooks (uninstall.sh takes the same default) |
| `--dry-run` | off | Print the merged settings and write none of it. The guard files are still copied (and the old ones kept), so to preview without touching an installed guard, give a scratch `--dest` and `--settings` |

The guard has options of its own (for example `--ttl-hours 12`, `--state-minutes 15`, `--held-minutes 30`). They go into the hook commands: add `--name value` after `--state "$G/state"` in `settings.snippet.json` before installing. The table is in INSTALL.md ("Options"). An option name that code-guard doesn't know stops install.sh before it changes anything; one added to settings.json by hand is ignored and named in `log/errors.log` once a day.

## The CLAUDE.md rules it assumes

code-guard enforces; your CLAUDE.md explains. Without the rules written down, Claude meets a refusal without knowing why the rule exists. `CLAUDE.example.md` in this folder is a generic text to copy from: the external-calls rule, the `External calls:` line, the one-workflow-at-a-time rule, the settings rule, the layout the guard assumes (clones at `ROOT/repos/github.com/ORG/REPO`), and the exact approval lines. It is not named `CLAUDE.md` on purpose, so that Claude Code does not load it as instructions from this folder.

## Check it

From a terminal:

    perl selftest.pl "$PWD"                # the files in this folder (what install.sh runs first)
    perl ~/.claude/code-guard/selftest.pl  # the installed copy

The last line should read `N passed, 0 failed` (N is in INSTALL.md, "Check it"). Where this system cannot do something a part of the self-test needs (for example making a folder read-only while running as root, or a symbolic link on Windows), that part is skipped: a `skip NAME: reason` line says why, the last line ends with the number of skip lines (`, K skipped`; `, 0 skipped` where nothing was skipped), and a skipped part is never counted as passed. The run takes about 3 minutes; some checks wait on purpose for a few seconds. It feeds synthetic hook inputs to the guard with a throwaway root, state and home folder, and makes no network calls. Without a folder argument it tests the installed copy; `perl selftest.pl DIR` tests the files in DIR.

In a live session: `/hooks` lists the hooks, and `~/.claude/code-guard/state/log/guard-YYYYMMDD.log` (UTC date) has one tab-separated line per decision: time (UTC), hook, session (first 8 characters), agent, tool, the decision, milliseconds, reason. The decision is `allow` or `deny`, or `allow+note` (an external call that went through with a note), `recorded` (the post-hook row of such a call, or a workflow launch), `block` (the Stop hook refused a report) or `violation-logged` (a Stop row that only logs the missing line). A line with `verdict` or `bg-end` where the decision goes, just before a hook's own line, says what that hook settled on its way: a message whose verdict voids its flags, or the end of a call that ran in the background. INSTALL.md ("Where its records are", "If the guard breaks") lists the other files.

## Turn it off

- **One session**, from a terminal: `claude --settings '{"disableAllHooks": true}'`. Claude Code's docs say this applies whatever a project's settings say; it was not tested here. (Inside a session under the root, code-guard refuses a command that starts Claude Code like that.)
- **For good**, from a terminal: `bash ~/.claude/code-guard/uninstall.sh` removes the hooks from `settings.json` (a backup is written first) and keeps the ledgers and logs. `--purge` also deletes `~/.claude/code-guard`, unless a settings file still runs the guard there (the one it worked on, the default one, or one install.sh put hooks into): then it keeps the folder, names the file and exits 1, because hooks whose launcher is gone block every call they gate. `--dry-run` prints what it would write.
- Then restart running sessions: a hook removed from settings is not guaranteed to leave a session that is already running.

## Uninstall

That is the "for good" line above. If `~/.claude/code-guard` is already gone, run `bash uninstall.sh` from this folder, or the one-line command in INSTALL.md ("Turn it off"). To remove the guard folder by hand afterwards: `rm -rf ~/.claude/code-guard`.

## Roll back

- **Settings:** every install, and every uninstall that takes hooks out, first copies the settings file to `settings.json.code-guard-backup-YYYYmmdd-HHMMSS` next to it (an uninstall that finds no code-guard hooks leaves the file as it was, and makes none where there was none). Copy the one you want back over `settings.json`; the oldest is the file as it was before the first install, if there was one (an install onto no settings file makes no backup).
- **Guard files:** every install that replaces files first copies them into `~/.claude/code-guard/backup-before-install-YYYYmmdd-HHMMSS` and prints that folder. To go back, from a terminal: `cp -p ~/.claude/code-guard/backup-before-install-YYYYmmdd-HHMMSS/* ~/.claude/code-guard/`. A first install replaces nothing and makes no such folder.
- Then restart running sessions.

## Known limits

code-guard is a stop-gap against a model that drifts, not a sandbox against one that tries. The reference list is in INSTALL.md ("Settings and guard files", "If the guard breaks"); the main gaps:

- **A project can switch the hooks off.** code-guard is a user-level hook: install.sh puts its hook groups in `~/.claude/settings.json`. A session in a project whose own settings turn hooks off runs without it, and only managed settings, which code-guard does not install, can prevent that (INSTALL.md, "Managed settings").
- **When the transcript can't be used** (no transcript file, no prompt row within 5 seconds of the hook's record, a file it can't read or parse, or a row already older than the last 4 MiB of the file at the first call after the message) the guard can't tell a message you typed from a prompt Claude scheduled for itself, so that message approves nothing: no settings or guard change, no held approval for the agents launched under it, and no TaskStop by its stop words. When a file is there, sending the message again usually works; a session that writes no transcript (`--no-session-persistence`) can't approve such a change at all. So a message with large pasted images or text (its row starting more than about 4 MiB before the end of the transcript at Claude's first call after it) approves nothing: send the approval as a separate short message. A newer message that the prompt hook missed is noticed only while its row is in the last 4 MiB of the transcript (2.5% of real calls came more than 4 MiB after their prompt's row, so a missing row there is not held against you).
- **The settings rule is a stop-gap.** It does not see a script run by name whose file holds the path (`python3 fix.py`), a copy of install.sh made and run on one line, `launchctl load` of a plist that starts something else, a tampered program named like a reader, a command in a session whose working folder is outside the root, data that reaches a program through a file, or the removal or move of a folder above a project's `.claude` folder (`rm -rf` or `mv` of a sandbox or worktree folder: the settings files and the `.claude` folder itself are covered, the folders above them are not). It also refuses some harmless commands (an interpreter that only reads a settings file). Only managed settings close these routes; INSTALL.md ("Managed settings") describes them and nothing was done there.
- **Listed scripts** (`external-tools`) are seen when a command line runs the file by its path, with any interpreter, `cd`, `env`, `time`, `sudo`, `timeout`, `bash -c` or a symlink. Not seen: a run by a bare name found on PATH, an alias or a function, a run from inside another script file (a possible-call note only), and variables set in shell startup files or by an earlier tool call. Where the guard can't tell whether two runs are the same call, it counts the run and never hints it as a repeat.
- **Headless runs** (`claude -p`) are not marked in the hook input, so the guard does not tell them apart. Their prompts approve nothing all the same: the one headless transcript checked (Claude Code 2.1.334) writes its prompt row with `promptSource` and `turnOrigin` "sdk" and no `origin`, which is not a row you typed, and a run that writes no transcript (`--no-session-persistence`) has nothing to judge by. A settings or guard change from a headless run needs your own session. If a later Claude Code marks such rows as typed by a person, this no longer holds.
- **A bare "go"** that follows an approval line Claude wrote by mistake approves a settings or guard change of any kind, for the turn it starts and for the agents launched in it for up to 90 minutes. Read what Claude asks before you answer.
- **The files the guard reads under `~/.claude/projects`** (session transcripts, agents' transcripts and sidecar files, workflow journals and the run summaries) are protected from clear writes only: Write, Edit, NotebookEdit and the shell writers the settings rule knows (a redirect, tee, cp, mv, ln, rm, truncate, touch, chmod, sed -i, dd and the like) need the same approval as a settings file. Not seen: inline code that writes (`python3 -c`, `node -e`), a script run by name, `find -delete`, `tar -x` into the folder, and Claude Code's task output files under `/private/tmp`. Reading them is free, and so is removing or moving a folder where none of them can lie (a workflow result folder, whatever its size). An agent's grant relies on Claude Code's own sidecar file for the agent, which is not documented.
- **What ran live, and what did not.** Ran live on 2.1.351 (2026-12-17), with a person typing the messages: the approval words (also "code guard" and "codeguard"), a wake that approved nothing, the held approval for an agent launched from the REPL (its write went through as `held-grant`), the stop line, writes to a session transcript and to an agent's sidecar file in the projects folder, the hints for a relaunch, a clone, a repeat, a branch read and a call in flight, a call that moved to the background (a shell command run from the REPL that passed its timeout) and ended through its task notification, a `git clone --bundle-uri` that was recorded as an external call, and task notifications, which are otherwise ignored as designed. Two commands the user typed with `!` showed the option check (an unknown option is ignored and logged once) and the root in messages, and `merge-settings.py render` refused an unknown option. **Not run live:** the end of a background call by its closing line, a TaskStop or the one-hour cap, a call sent to the background with Ctrl+B or run_in_background, the asks that survive notifications, the transcript check with no usable transcript and headless runs, the agent transcript path, the install backup, the snippet template, most of rule 1's reads, a big folder in the projects folder, the stop words after a void prompt record, the time of the prompt record, the possible-call notes, the scripts listed in `external-tools` and the rest of the audit and review fixes (INSTALL.md, "What ran live, and what did not", has the full list). The held approval has a live check to run again after a Claude Code update (INSTALL.md, "Live check of the held approval").

## Platform

macOS only. The self-test passes on macOS 26.7 (arm64) with Claude Code 2.1.351 installed, and the unchanged rules ran live on 2.1.351 in a session of several hours with no internal error logged; earlier builds were checked live on 2.1.337 to 2.1.340. It is tied to the Mac in three places:

- The workflow rules, and the rule for a call that moved to the background when its post hook names no output file, look for Claude Code's task output files under `/private/tmp/claude-*/`, the macOS temporary folder (`code-guard-main.pl`: the TaskStop gate, the workflow list and `bg_out_path`).
- The hook commands call perl by absolute path: `/usr/bin/perl`, the system Perl of macOS (5.34.1 on the Mac it was tested on), or, when there is none, the first perl on PATH when install.sh ran. Run install.sh again if that perl moves.
- To tell whether a workflow run it recorded is still going, it checks that the `claude` process that started it still exists with the same start time, as `/bin/ps -o lstart=` prints it (`code-guard-main.pl`, `wf_alive` and `proc_start`). The format was checked against the macOS `ps` only.

Paths are also compared with the `/System/Volumes/Data` prefix removed, and without regard to letter case on macOS and Windows, whose disks ignore it (on Linux, where a name in another case is another file, case counts); on Windows `D:\x`, `D:/x` and Git Bash's `/d/x` are one path. Managed settings are looked for under `/Library/Application Support/ClaudeCode` and `/Library/Managed Preferences`. A Linux port was not attempted.

## Files

| File | Purpose |
|---|---|
| `install.sh`, `uninstall.sh`, `merge-settings.py` | Add or remove the hooks; `merge-settings.py render` prints the hook commands for a guard folder and a root |
| `code-guard.pl` | The launcher: scope check, fast path for post hooks, fail-closed wrapper |
| `code-guard-main.pl` | The rules |
| `settings.snippet.json` | The hooks block, as a template with `@GUARD_DIR@` and `@ROOT@` filled in at install |
| `selftest.pl` | The self-test |
| `INSTALL.md` | The detailed reference |
| `CLAUDE.example.md` | Example CLAUDE.md rules |
| `external-tools` | Not in this folder: your own list of scripts to count as external calls, kept in the guard folder; `install.sh` never replaces it |

## License

MIT, see LICENSE. code-guard is an independent project, not made or endorsed by Anthropic.
