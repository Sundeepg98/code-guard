# Review fixes: status and plans

This branch fixes findings from a code review of d0f8371649d0, made on 2026-12-18. The review found 50 items: 48 confirmed and 2 likely but unconfirmed (P1, P2). This file lists every one of them, what has been done, what is planned, and how far the work has been tested. It is a working file for this branch; drop it before merging to main if you like.

This branch is shared from now on. It will not be rebased or force-pushed: other work joins it by merge or by commits on top.

## How far it has been tested

- Each fix adds self-test cases that fail at d0f8371649d0 and pass after the fix.
- Full self-test runs, on Windows 11 with the perl that ships with Git for Windows (5.38.2), used a modified copy of selftest.pl: git pointed at Git for Windows' git, the symlink setup step prints instead of dying, and the installer block removed. They ran at F1, F1b, F2, F3, F4 and at 7ebf80362a2f, which holds F6 and the work under "Other work on this branch": 947 to 1031 checks passed, and the same 9 checks failed at every commit, the same 9 that fail at d0f8371649d0 on that machine.
- At 7ebf80362a2f, 3 of the checks it adds failed on that machine as well, from the machine rather than the code: one needs a real symbolic link, and perl's symlink() there makes a copy; two look for the script's path in a summary cut to 120 characters, and that run's temporary folder made it 133 (with a shorter temporary folder both pass).
- On macOS, 1056 checks passed at 7ebf80362a2f, on top of a7a330aab51f, as reported with that commit.
- Nothing on this branch has been run on Linux, and nothing has had an independent review yet.

## How to check

```
git fetch origin
git switch fix/review-2026-12-18
perl selftest.pl .
```

Then run the same at d0f8371649d0 (`git switch --detach d0f8371649d0`). A check that passes there and fails here is a regression. Each commit message says what it fixes and why.

## Fixed on this branch (5 findings, plus 1 found while fixing)

| Item | Severity | What is wrong | Commit |
|---|---|---|---|
| F1 | critical | The settings rule judged a variable written with a default (`${HOME:-...}` and the other parameter forms) by its default word instead of its real value. | 48f94d974734 |
| F1b | not in the review | An unresolved name stopped the names after it from resolving. Found while fixing F1. | 7ef15239d8bc |
| F2 | critical | A backslash-newline after a redirect operator hid the redirect's target. | 5798a5d44af4 |
| F3 | critical | MCP tool calls could write the settings and guard files without the settings and guard-file checks. | a3675b6bc27c |
| F4 | medium | The guard died on some hook input it should accept, and failed closed. | 74c7554af8e7 |
| F6 | medium | A declined Workflow launch held the one-at-a-time slot for 180 s. Fixed for Workflow launches; its other two parts wait on the open question below. | 202494553440 |

## Other work on this branch

- 7ebf80362a2f, external calls: a script listed in an optional `external-tools` file in the guard folder counts as an external call when it runs (a ledger entry, a line the External calls check asks for, the repeat hint), told apart by its kind, its words, the content of the input files and the values of the variables the list names for it. Without the file nothing changes. With or without it, `dig` and `nslookup` run from a script leave a possible-call note, and `perl -e 'alarm shift; exec @ARGV' SECONDS` is read like `timeout`, so the command it starts is the one judged. It adds 27 self-test checks.

## Pending in this round (19)

Code fixes, one commit each, each with self-test cases that fail before the fix and pass after it:

| Item | Severity | What is wrong |
|---|---|---|
| F7 | medium | Rule 1's look into a partial clone can fetch missing objects from the network. Its new self-test case is written and kept locally until the fix is ready. |
| F8 | medium | The 7-day clean-up dates a session folder by one file, not by activity, so it can delete a live session's folder mid-turn. |
| F11 | medium | Approval and stop words match anywhere in a message, so a negated or unrelated mention counts. |
| F12 | medium | git commands that rewrite the working tree (checkout, reset --hard, stash, merge and others) can replace a tracked .claude/settings.json without the settings rule seeing it. |
| F13 | medium | Some spellings of gh api reads at a pinned SHA are missed. |
| F14 | medium | A literal SHA read is only noted, not blocked, when its URL arrives indirectly or is spelled unusually. |
| F15 | medium | PowerShell network cmdlets are neither stopped nor recorded. |
| F16 | medium | GitHub-call output is not saved when the call text contains a word such as token, secret or cookie (a repo named tokenizer, say), yet the hint says it was saved. |
| F18 | medium | Self-test gap: it cannot tell which rule refuses a hook-disabling `claude --settings` call. |
| F19 | medium | Self-test gap: stop words other than "stop", and the negation filter, are untested. |
| F20 | medium | Self-test gap: masking, the 7-day clean-up and the file modes promised in "What it stores" have no case. The modes part cannot be shown on Windows. |
| F21 | medium | Self-test gap: the snippet's matcher, timeouts, onFailure and event wiring are never asserted. |

Doc corrections, in one commit:

| Item | Severity | What is wrong |
|---|---|---|
| F17 | medium | README and INSTALL.md give Claude Code 2.1.295 as the minimum; the PreSkillShellCommand hook needs 2.1.332. |
| F33 | low | INSTALL.md says prompt.json holds only a yes/no flag; it also keeps the stop sentence (masked, up to 160 characters). |
| F34 | low | README says state files are 0600; several are created with the default mode. |
| F35 | low | README item 9 says agents keep an approval "until they stop"; it also ends on a stop message or 90 minutes after the approving message. |
| F36 | low | INSTALL.md's backup-name suffixes (-2, -3) do not match what merge-settings.py writes. |
| F37 | low | INSTALL.md says find -exec always removes a reader's standing; the code keeps it in one case. |
| F38 | low | README lists the log's decision values as allow or deny; the code writes more values. |

Also in this round, one commit each:
- `.gitattributes` so GitHub shows the repo as Perl (it shows about 45% Prolog today).
- A GitHub Actions workflow that runs the self-test on every push and pull request.

## Covered by the cross-platform port (7)

| Item | Severity | What is wrong |
|---|---|---|
| F5 | medium | The launcher compares the root as an exact string, so a differently spelled root turns the guard off. |
| F10 | medium | install.sh and uninstall.sh ignore CLAUDE_CONFIG_DIR. |
| F24 | low | PowerShell gets only a plain-text settings check, which no doc describes. |
| F30 | low | Settings files that start with a byte-order mark are not handled. |
| F47 | low | The Rule-1 block is skipped with one printed line, and the run still exits 0, when /usr/bin/git is missing. |
| F48 | low | One unsupported setup call ends the whole self-test. |
| P2 | likely, unconfirmed | Rule set 2 depends on undocumented Workflow output shapes and on /private/tmp, and a mismatch fails open. |

## Not scheduled yet (19)

| Item | Severity | What is wrong |
|---|---|---|
| F9 | medium | uninstall.sh --purge deletes the guard folder even when hooks remain in another settings file, which then blocks every gated tool. Needs an uninstaller run to test. |
| F22 | low | Some download and object-read forms at a pinned SHA are only noted, not blocked. |
| F23 | low | Some wrapper commands are not looked through, which gives a silent allow with no log entry. |
| F25 | low | Three small mismatches with INSTALL.md: the External calls line check, the known-reader list, and the guard's own dry-run and render commands. |
| F26 | low | A void approval's refusal says the message does not mention settings when it does. |
| F27 | low | A workflow-list entry with a non-numeric pid crashes the check and blocks every Workflow launch; INSTALL.md says a damaged list reads as no runs. |
| F28 | low | The command-substitution limit trips at 151, not the stated 300, and its refusal gives the wrong reason. |
| F29 | low | The known-readers pass has a 2.5 s time budget, so the same command can pass or fail depending on machine load. |
| F31 | low | Install, uninstall and reinstall are not exact inverses or transactional. |
| F32 | low | DesignSync and McpTaskCheck are gated, but no Claude Code doc describes them. |
| F39 | low | The Workflow remote-isolation refusal matches only one spelling of the script text. |
| F40 | low | Self-test gap: the installer section uses a stub self-test that always passes, and nothing runs uninstall. |
| F41 | low | Self-test gap: the approval word "permissions" and promptSource "suggestion_accepted" have no case. |
| F42 | low | Self-test gap: README item 2's time windows are tested on one side only. |
| F43 | low | Self-test gap: Monitor and MultiEdit have no case on a real input, and most refused claude plugin and config forms are never tried. |
| F44 | low | A 1-2 s timing margin can fail a correct guard's install gate on a slow or busy machine. |
| F45 | low | The install gate checks the exit code only, not the expected number of checks. |
| F46 | low | Self-test gap: denied() accepts any deny, the fail-closed internal-error deny included, so a case can pass for the wrong reason. |
| P1 | likely, unconfirmed | A project's own .claude/settings.json can switch off every code-guard hook. |

## Plans

1. **Finish this round.** It resumed on top of 7ebf80362a2f; the next item is F7.
2. **Cross-platform port.** code-guard should work on any machine Claude Code runs on: macOS, Linux, and Windows with Git for Windows. Nothing that works on macOS today may change. The work:
   - Paths: one normalisation for every path the guard compares (drive letters, backslashes, `/c/` forms, case on case-insensitive file systems), so the scope check (F5) and the settings and guard-folder protection hold for every spelling.
   - Process start times without the macOS-only `ps -o lstart` (`/proc` on Linux, a Windows equivalent).
   - Background task output found on each OS, or from the path Claude Code reports, and never failing open (P2).
   - Junctions, symlinks and hardlinks to protected files on Windows.
   - What the 0700/0600 modes mean on NTFS, documented.
   - PowerShell: writes to protected files and network cmdlets (F24, with F15).
   - Writes made through cmd.exe from Bash.
   - The installer and snippet on each OS, including CLAUDE_CONFIG_DIR (F10) and settings files with a byte-order mark (F30). On Windows without Git Bash, Claude Code runs hooks in PowerShell, where the snippet fails, so the installer refuses with a clear message instead of installing hooks that would block every call.
   - perl found on PATH when `/usr/bin/perl` is missing.
   - The self-test: every section runs, or skips with a printed reason and a count; a skip never counts as a pass (F47, F48).
   - CI on macos-latest, ubuntu-latest and windows-latest.
   - README and INSTALL.md: install steps for each OS and the known differences.
3. **Before anything merges to main:** an independent check of every fix, then the owner's decision.

## Not on this branch

- F7's new self-test case: written, and kept locally until its fix is ready.

## Open question for the owner

F6's other two parts: a declined call, and a command a skill injects, never get a Post event from Claude Code, so the same command run again soon afterwards still gets the "in flight" hint once. INSTALL.md documents that behaviour today, so changing it would change a documented promise.
