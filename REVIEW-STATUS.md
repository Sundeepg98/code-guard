# Review fixes: status and plans

This branch fixes findings from a code review of d0f8371649d0, made on 2026-12-18. The review found 50 items: 48 confirmed and 2 likely but unconfirmed (P1, P2). This file lists every one of them, what has been done, what is planned, and how far the work has been tested. It is a working file for this branch; drop it before merging to main if you like.

This branch is shared from now on. It will not be rebased or force-pushed: other work joins it by merge or by commits on top.

## How far it has been tested

- Each fix adds self-test cases that fail before the fix (at d0f8371649d0, and from F7 on also at the commit before the fix) and pass after it.
- Full self-test runs, on Windows 11 with the perl that ships with Git for Windows (5.38.2), used a modified copy of selftest.pl: git pointed at Git for Windows' git, the symlink setup step prints instead of dying, and the installer block removed. They ran at F1, F1b, F2, F3, F4 and at 7ebf80362a2f, which holds F6 and the work under "Other work on this branch": 947 to 1031 checks passed, and the same 9 checks failed at every commit, the same 9 that fail at d0f8371649d0 on that machine.
- At 7ebf80362a2f, 3 of the checks it adds failed on that machine as well, from the machine rather than the code: one needs a real symbolic link, and perl's symlink() there makes a copy; two look for the script's path in a summary cut to 120 characters, and that run's temporary folder made it 133 (with a shorter temporary folder both pass).
- On macOS, 1056 checks passed at 7ebf80362a2f, on top of a7a330aab51f, as reported with that commit.
- From 2026-12-18 every push runs the whole self-test on GitHub, on macos-latest, ubuntu-latest and windows-latest (`.github/workflows/selftest.yml`), and no test runs on a local machine. At bd188a1daf0a plus the workflow, macOS and Linux pass 1062 of 1062; Windows stops at the symbolic-link setup step (F48, in the port), with 8 failures before it.
- On a lane branch a red-check step also runs that branch's selftest.pl against the code at its merge-base with this branch, so a fix's new cases are seen failing in the same run as the fix. Its first run showed F7's and F8's new cases failing against 7ebf80362a2f, on macOS and on Linux.
- A review of F1 to F6 on macOS, by the owner's Mac session, is on the comms branch: 1029 of 1029 passed at a7a330aab51f; F1b, F2, F4 and F6 hold; F1 and F3 need follow-ups and the check counts in the docs are stale (R1 to R5 below).
- Batch 2 adds the OS switch and path key for the cross-platform port. Its GitHub run (50309641796): macOS and Linux 1069 passed, 0 failed; Windows stops at the same symlink step. INSTALL.md still says 977 checks; R5 corrects the counts at the end of this round.
- Batch 3 adds R1 to R3, the macOS review's follow-ups to F1, F1b and F3. Their lane run (50310903957, before rebasing onto batch 2): macOS and Linux 1089 passed, 0 failed, and the red-check failed exactly the 19 new cases; Windows stops at the same symlink step.
- Batch 5 adds F11, F19, F20 and F26. Their lane run (50320087287): macOS and Linux 1111 passed, 0 failed; the red-check failed exactly F26's six new cases. F19 and F20 add tests for behaviour the guard already had, so their proof is a run against a copy with that behaviour removed (Linux and Windows), where exactly their new checks fail.
- Batch 6 adds F47, F48 and the Windows run to the end. Its lane run (50319134469, the same patches before rebasing): Linux 1096 passed, 0 failed, 0 skipped. Windows 1062 passed, 12 failed, 11 skipped: the 12 failures are the installer, render and options checks, which fail on Windows until the installer port lands; they are product failures, so they are not skipped.
- Batch 7 adds the shared Windows path helper and the docs fixes. Lane runs: the helper (50332913212) Linux 1115 passed, 0 failed, 0 skipped, Windows 1081 passed, 12 failed, 11 skipped; the docs (50331607463) Linux 1111 passed, 0 failed, 0 skipped, Windows 1077 passed, 12 failed, 11 skipped. The 12 Windows failures are the installer, render and options checks that the installer port fixes.
- Batch 8 adds F13 to F16 and F22 (GitHub reads and network calls). Lane run 50335532150: Linux 1181 passed, 0 failed, 0 skipped; Windows 1147 passed, 12 failed (the installer, render and options checks the installer port fixes), 11 skipped.
- Batch 9 adds F27, F39 and P2 with the workflow-rule port (X1, W2, W3, X2). Lane run 50340104188: Linux 1134 passed, 0 failed, 2 skipped; Windows 1102 passed, 12 failed (the installer checks), 11 skipped.
- Batch 10 adds F12 and F18. Lane run 50341707029: Linux 1196 passed, 0 failed, 0 skipped; Windows 1162 passed, 12 failed (the installer checks), 11 skipped. F18 was also proven by a mutant branch: the mutant failed exactly F18's ten cases.
- Batch 11 merges the installer work (13 commits). Lane run 50341200889: Linux 1156 passed, 0 failed, 1 skipped; Windows 1137 passed, 0 failed, 12 skipped, the first Windows run with no failures. macOS first runs it on the shared branch after this push. Known gap, being fixed: the install gate counts skipped checks as missing, so an install on a system that skips checks by design (Windows, a root user, no /usr/bin/git) is refused.
- Batch 12 adds F25's code part: the External calls line needs its label, and the refusal names more read-only tools. Lane run 50342674485: Linux 1222 passed, 0 failed, 0 skipped; Windows 1188 passed, 12 failed (the installer checks, fixed since in batch 11), 11 skipped.
- Batch 11 on this branch (run 50347651737): Linux 1324 passed, 2 failed, 3 skipped; Windows 1305 passed, 4 failed, 12 skipped. Every failure is review/F18-07 to F18-10, a clash between X2 (each system protects its own managed settings folder) and F18's cases (every system's folder on every system); being fixed. The installer passes on Windows here too. macOS did not run: GitHub acquired no macOS runner and cancelled the job after 15 minutes.
- Batch 13 adds W1: the guard walks and compares every path it checks with the path helper, so on Windows one file in any spelling is one path. Lane run 50348144971 (with F5 on top, which is not in this batch): Linux 1331 passed, 2 failed, 3 skipped; Windows 1311 passed, 5 failed, 12 skipped. W1's five new cases pass on both and fail at the commit before; the failures are F18-07 to F18-10 (above) and one F5 check.
- Batch 13 on this branch (run 50354254446): macOS 1367 passed, 0 failed, 4 skipped, the first macOS run since batch 8; Linux 1366 passed, 2 failed, 3 skipped; Windows 1347 passed, 4 failed, 12 skipped. The failures are F18-07 to F18-10 only, as in batch 11.
- Batch 14 fixes that clash: every system's managed settings locations are protected on every system, each with its own letter-case rule (X2). Lane run 50355052269: Linux 1368 passed, 0 failed, 3 skipped; Windows 1351 passed, 0 failed, 12 skipped. Its red-check failed exactly F18-07, F18-08 and the two new X2 checks on Linux, and those plus F18-09 and F18-10 on Windows.
- Batch 15 adds F5: the launcher compares the session's folder with the root by the path key, so on Windows `D:\x\sub` lies under a root written `D:/x` or `/d/x`. Lane run 50354214442: Linux 1369 passed, 2 failed, 3 skipped; Windows 1350 passed, 4 failed, 12 skipped; the failures are F18-07 to F18-10, fixed in batch 14. Its 3 new checks pass on both and fail at the commit before. Batch 14's own run (50360976331) was cancelled by this push soon after it started; batch 15's run covers both.
- Batch 15 on this branch (run 50361603329): Linux 1370 passed, 1 failed, 3 skipped; Windows 1353 passed, 1 failed, 12 skipped. The one failure is F5's copy check, which batch 14's new comment on `our $OSNAME` broke; fixed in batch 16. macOS did not run: GitHub acquired no macOS runner.
- Batch 16 adds F23, F28 and F29 (wrappers, the command-substitution limit, a work budget for the known-readers check), F41 to F43 (self-test gaps), a self-test check that every findings row runs inside the root, W4 (links to settings files, from sh and PowerShell), the refusal of writes to Claude Code's policy registry keys on Windows, and the fix to F5's copy check. Lane runs: 50356438953 (F23 to F43, on batch 13), Linux 1411 passed, Windows 1392 passed, failing only F18-07 to F18-10, fixed in batch 14; 50362022566 (W4 and the registry keys), Linux 1444 passed, Windows 1427 passed, failing only F5's copy check; 50364348411 (that check's fix), Linux 1371 passed, 0 failed, 3 skipped. Each red-check failed exactly its new cases.
- Batch 16 on this branch (run 50368048258): macOS 1490 passed, 0 failed, 4 skipped; Linux 1491 passed, 0 failed, 3 skipped; Windows 1474 passed, 0 failed, 12 skipped. The first run with no failure on all three systems.
- Batch 17 adds the docs for macOS, Linux and Windows (W11), with the policy registry keys described as a protection, and a change to the self-test workflow: a push to this branch now waits for the run in progress instead of cancelling it. Lane run 50368997983: Linux 1491 passed, 0 failed, 3 skipped; Windows 1474 passed, 0 failed, 12 skipped. Docs and workflow only, so the red-check matches.
- Batch 17 on this branch (run 50375514283): macOS 1490 passed, 0 failed, 4 skipped; Linux 1491 passed, 0 failed, 3 skipped; Windows 1474 passed, 0 failed, 12 skipped.
- Batch 18 adds the git class: git and gh in any letter case or with .exe, and git-NAME read as git NAME; git started through env -C, env -S, find -exec and the like, or from inline code; a gh alias or extension read as a command whose changes can't be told beforehand; and such a command (a pull, gh pr checkout, an unknown alias) refused in any repository that could hold a protected file, whether or not it tracks one, with a refusal that says to fetch first and then merge or rebase, which are checked. Also the path helper's follow-up. Lane run 50368412265: Linux 1521 passed, 0 failed, 3 skipped; Windows 1504 passed, 0 failed, 12 skipped; the red-check failed exactly the 21 new cases.
- Batch 18 on this branch (run 50376482429): macOS 1520 passed, 0 failed, 4 skipped; Linux 1521 passed, 0 failed, 3 skipped; Windows 1504 passed, 0 failed, 12 skipped.
- Batch 19 adds the refusal of a claude start with hooks switched off, as a class: a settings key spelled with escapes, an exported home folder, the Claude Code variables and flag that start it without hooks (setting them, not reading them), a settings env block, USERPROFILE, BASH_ENV, NODE_OPTIONS, PowerShell and wrapper forms, an unreadable settings file and the persistence forms; plus rows for the existing refusals. Lane runs: 50376764050 on batch 18, Windows 1576 passed, 0 failed, 12 skipped, its red-check failing exactly the 41 new deny rows (its Linux job failed in actions/checkout, before the self-test ran); 50369111129 on batch 16, Linux 1563 passed, 0 failed, 3 skipped, Windows 1546 passed, 0 failed, 12 skipped.
- Batch 19 on this branch (run 50383257269): macOS 1592 passed, 0 failed, 4 skipped; Linux 1593 passed, 0 failed, 3 skipped; Windows 1576 passed, 0 failed, 12 skipped.
- Batch 20 adds F11's code as the owner decided (only a message that asks for the change counts as approval; only a plain go after code-guard's own stop line lets Claude stop a running workflow; the kept stop sentence is masked before it is cut), and four self-test gaps: the logs' file modes, the kept stop sentence, the error log's clean-up, and a setup call that dies now fails one check instead of ending the run. Lane run 50380290805: Linux 1527 passed, 0 failed, 3 skipped; Windows 1510 passed, 0 failed, 12 skipped; the red-check failed exactly the 11 F11 cases.
- Batch 20 on this branch (run 50386228502): macOS 1598 passed, 0 failed, 4 skipped; Linux 1599 passed, 0 failed, 3 skipped; Windows 1582 passed, 0 failed, 12 skipped.
- Batch 21 adds the last git items: a git worktree move is judged by the folder it moves the worktree to (a move to a folder under the root is refused, in the same fail-closed class the owner kept); the repository check compares each system's managed folders by their path key; and a pin for a treeless clone, with an in-test control that must change what the clone lacks. Lane run 50386956835: Linux 1603 passed, 0 failed, 3 skipped; Windows 1586 passed, 0 failed, 12 skipped; the red-check failed exactly the 2 new deny checks.
- Batch 22 adds the N1 wording (the docs say how Claude Code ranks the Windows policy registry keys and no longer say who can write them), the listed-scripts class (other spellings of the timeout idiom, more name lookups, a listed script run by its bare name), and doc corrections (the missing-perl message, the Git Bash recovery, the Windows root, the placeholder list and the record modes). Lane run 50389549912 on batch 20: Linux 1603 passed, 0 failed; Windows 1586 passed, 0 failed; the red-check failed exactly the four new checks. Rebased onto batch 21 with no conflict.

## How to check

```
git fetch origin
git switch fix/review-2026-12-18
perl selftest.pl .
```

Then run the same at d0f8371649d0 (`git switch --detach d0f8371649d0`). A check that passes there and fails here is a regression. Each commit message says what it fixes and why.

## Fixed on this branch (45 findings, P1 and P2, plus 1 found while fixing, plus 1 from the macOS review)

| Item | Severity | What is wrong | Commit |
|---|---|---|---|
| F1 | critical | The settings rule judged a variable written with a default (`${HOME:-...}` and the other parameter forms) by its default word instead of its real value. | 48f94d974734 |
| F1b | not in the review | An unresolved name stopped the names after it from resolving. Found while fixing F1. | 7ef15239d8bc |
| F2 | critical | A backslash-newline after a redirect operator hid the redirect's target. | 5798a5d44af4 |
| F3 | critical | MCP tool calls could write the settings and guard files without the settings and guard-file checks. | a3675b6bc27c |
| F4 | medium | The guard died on some hook input it should accept, and failed closed. | 74c7554af8e7 |
| F6 | medium | A declined Workflow launch held the one-at-a-time slot for 180 s. Fixed for Workflow launches; its other two parts wait on the open question below. | 202494553440 |
| F7 | medium | Rule 1's look into a partial clone could fetch missing objects from the network. | 699bec2b84e6 |
| F8 | medium | The 7-day clean-up dated a session folder by its ledger alone, so it could delete a live session's folder mid-turn, its own included. | this commit |
| F11 | medium | Approval and stop words match anywhere in a message, so a negated or unrelated mention counts. Fixed as the owner decided: only a message that asks for the change counts as approval, and only a plain go typed after code-guard's own stop line lets Claude stop a running workflow. | fce99f2b700e, 155c45cc0b58, e034341c1d5c |
| F19 | medium | Self-test gap: stop words other than "stop", and the negation filter, are untested. | f6d3d199dd59 |
| F20 | medium | Self-test gap: masking, the 7-day clean-up and the file modes promised in "What it stores" have no case. The modes part cannot be shown on Windows. | f50cf5a98c24 |
| F26 | low | A void approval's refusal says the message does not mention settings when it does. | 7a220a617ed1 |
| F47 | low | The Rule-1 block is skipped with one printed line, and the run still exits 0, when /usr/bin/git is missing. | de59ba8062d4 |
| F48 | low | One unsupported setup call ends the whole self-test. | a8dce4bed412 |
| F17 | medium | README and INSTALL.md give Claude Code 2.1.295 as the minimum; the PreSkillShellCommand hook needs 2.1.332. | 5e9d048a2f42 |
| F33 | low | INSTALL.md says prompt.json holds only a yes/no flag; it also keeps the stop sentence (masked, up to 160 characters). | 5e9d048a2f42 |
| F34 | low | README says state files are 0600; several are created with the default mode. | 5e9d048a2f42 |
| F35 | low | README item 9 says agents keep an approval "until they stop"; it also ends on a stop message or 90 minutes after the approving message. | 5e9d048a2f42 |
| F37 | low | INSTALL.md says find -exec always removes a reader's standing; the code keeps it in one case. | 5e9d048a2f42 |
| F38 | low | README lists the log's decision values as allow or deny; the code writes more values. | 5e9d048a2f42 |
| F32 | low | DesignSync and McpTaskCheck are gated, but no Claude Code doc describes them. | 5e9d048a2f42 |
| P1 | likely, unconfirmed | A project's own .claude/settings.json can switch off every code-guard hook. The owner decided to document it as a known limit, with no managed settings; README and INSTALL.md now say so. | 5e9d048a2f42 |
| R4 | low | INSTALL.md says how the guard reads a lone surrogate escape (macOS review). | 5e9d048a2f42 |
| F13 | medium | Some spellings of gh api reads at a pinned SHA are missed. | 3e1ddfc9c0b5 |
| F14 | medium | A literal SHA read is only noted, not blocked, when its URL arrives indirectly or is spelled unusually. | a6427f213710 |
| F15 | medium | PowerShell network cmdlets are neither stopped nor recorded. | 23c04d67e9ae |
| F16 | medium | GitHub-call output is not saved when the call text contains a word such as token, secret or cookie (a repo named tokenizer, say), yet the hint says it was saved. | 6c468c730004 |
| F22 | low | Some download and object-read forms at a pinned SHA are only noted, not blocked. | d3b99051fb6e |
| F27 | low | A workflow-list entry with a non-numeric pid crashes the check and blocks every Workflow launch; INSTALL.md says a damaged list reads as no runs. | 0806e974ffba |
| F39 | low | The Workflow remote-isolation refusal matches only one spelling of the script text. | 6c46cabbf3a0 |
| P2 | likely, unconfirmed | Rule set 2 depends on undocumented Workflow output shapes and on /private/tmp, and a mismatch fails open. | 8aa434283a74 |
| F12 | medium | git commands that rewrite the working tree (checkout, reset --hard, stash, merge and others) can replace a tracked .claude/settings.json without the settings rule seeing it. | f54ca7a6793e |
| F18 | medium | Self-test gap: it cannot tell which rule refuses a hook-disabling `claude --settings` call. | fbce45e402ad |
| F36 | low | INSTALL.md's backup-name suffixes (-2, -3) do not match what merge-settings.py writes. | 1b505fa400ca |
| F21 | medium | Self-test gap: the snippet's matcher, timeouts, onFailure and event wiring are never asserted. | 73f83bef5ce3 |
| F30 | low | Settings files that start with a byte-order mark are not handled. | 4ffe606deea1 |
| F10 | medium | install.sh and uninstall.sh ignore CLAUDE_CONFIG_DIR. | dd635a9d26c1 |
| F9 | medium | uninstall.sh --purge deletes the guard folder even when hooks remain in another settings file, which then blocks every gated tool. Needs an uninstaller run to test. | 63bd7902969a |
| F40 | low | Self-test gap: the installer section uses a stub self-test that always passes, and nothing runs uninstall. | da4c81293e69 |
| F44 | low | A 1-2 s timing margin can fail a correct guard's install gate on a slow or busy machine. | cf9e388e23d8 |
| F45 | low | The install gate checks the exit code only, not the expected number of checks. | fcecc14ee851 |
| F25 | low | Three small mismatches with INSTALL.md: the External calls line check, the known-reader list, and the guard's own dry-run and render commands. | 5e9d048a2f42, 41daf61ffd16 |
| F5 | medium | The launcher compares the root as an exact string, so a differently spelled root turns the guard off. | bccefa9d3964 |
| F23 | low | Some wrapper commands are not looked through, which gives a silent allow with no log entry. | 98c2ae915943 |
| F28 | low | The command-substitution limit trips at 151, not the stated 300, and its refusal gives the wrong reason. | 17c4e9e5d421 |
| F29 | low | The known-readers pass has a 2.5 s time budget, so the same command can pass or fail depending on machine load. | 1bcbbb8f419e |
| F41 | low | Self-test gap: the approval word "permissions" and promptSource "suggestion_accepted" have no case. | 72bc94fe6181 |
| F42 | low | Self-test gap: README item 2's time windows are tested on one side only. | ada3cd7428ef |
| F43 | low | Self-test gap: Monitor and MultiEdit have no case on a real input, and most refused claude plugin and config forms are never tried. | c92507ffe4c0 |

## Other work on this branch

- `.gitattributes`: GitHub shows the repository as Perl, not Prolog.
- `.github/workflows/selftest.yml`: the self-test on macOS, Linux and Windows for every push and pull request, with the red-check step on lane branches.
- 7ebf80362a2f, external calls: a script listed in an optional `external-tools` file in the guard folder counts as an external call when it runs (a ledger entry, a line the External calls check asks for, the repeat hint), told apart by its kind, its words, the content of the input files and the values of the variables the list names for it. Without the file nothing changes. With or without it, `dig` and `nslookup` run from a script leave a possible-call note, and `perl -e 'alarm shift; exec @ARGV' SECONDS` is read like `timeout`, so the command it starts is the one judged. It adds 27 self-test checks.
- The OS switch and path key that the cross-platform port builds on (`cg_os`, `cg_path_key`), with 7 checks.
- The GitHub self-test runs the system Perl on every OS (`/usr/bin/perl`; on macOS that is 5.34.1, not the newer Perl that Homebrew puts first) and prints which Perl it found and which it used. Branches made only to prove a test can fail run on Linux only.
- The self-test runs to its end on Windows. A check this system cannot set up (symlinks that are copies, read-only folders and files that are not enforced, a disk limit that is not enforced) is skipped with its reason printed and counted; a skip never counts as a pass. The last line reads "N passed, M failed, K skipped".
- Lane branches run the self-test on Linux and Windows; macOS runs on this branch after each merge.
- A shared Windows path helper: cg_path_walk turns any Windows spelling of a path (a drive with either slash, /d/x, /cygdrive/d/x, \\?\ and \\.\ forms, UNC) into one Perl can open, with .. stopping at the root; cg_path_root gives the root it starts from. macOS and Linux are unchanged.
- The workflow rules now work on Linux and Windows as well as macOS: they read the claude process's start time with /bin/ps or a ps on the PATH (X1), tell whether that process still runs and when it started (W2), and find a session's task output where Claude Code writes it on each system, never letting a TaskStop through unseen (W3). The settings rule protects each system's own managed settings folder (X2).
- The installer works on Windows (W8): it finds the settings file Claude Code reads there, refuses to install without Git Bash (X3), and the hook commands run the perl that install.sh found (X1). The docs say the 0700 and 0600 modes do not hold on Windows (W5). On macOS the hook commands now compare the session's folder with the root in any letter case, as the guard itself does, and on macOS and Linux they ignore doubled slashes.
- Every path the guard checks goes through the path helper (W1): on Windows `D:\x`, `D:/x` and `/d/x` are one path, and the comparison ignores letter case on macOS and Windows but not on Linux.
- Links: a symbolic link, junction or hard link made to or inside a .claude folder or a settings file is refused, from sh and from PowerShell (W4).
- On Windows, writes to Claude Code's policy keys in the registry are refused, as writes to the managed settings folders are.
- The self-test refuses a findings row that runs outside the root, where the guard does nothing and the row would test nothing.
- The self-test's two summary checks hold with a long temporary folder path, which the macOS review reported (9707a0e066e7).
- The docs say code-guard runs on macOS, Linux and Windows, and where the three differ (W11).
- The self-test workflow replaces a lane branch's run in progress on a new push; on any other branch the new run waits, so a shared run is never cancelled.
- Git: all 7 gap classes closed (3 medium, 4 low): git and gh spellings, git started through other programs, gh aliases and extensions, commands whose changes can't be told beforehand, a worktree move, the managed folders by path key, and a treeless clone.
- Turning hooks off: 7 gap classes closed (2 high, 4 medium, 1 low); every way the fresh check found to start claude with hooks switched off is refused as a class, and reading the variables involved stays allowed.
- Self-test: 4 gap classes closed (low): the logs' file modes, the kept stop sentence, the error log's clean-up, and a setup call that dies.
- Scripts listed in external-tools: all 3 gap classes closed (1 medium, 2 low).
- Docs: 5 of the 6 doc gaps closed (one by batch 20's F11 docs); the last waits for the installer's new text.

## Pending in this round (50 of the 77 gap classes from the fresh checks, plus 4 from the macOS review)

From 2026-12-18 each merged batch is re-checked by an agent that wrote none of its code, asking whether the fix closes the whole class of its finding or only the cases listed. These are the classes still open, counted by area and severity; each is fixed with its own cases, and the agent that found it re-runs its check before the fix is merged. Exact routes stay off this branch until their fix ships.

| Area | High | Medium | Low | Lane |
|---|---|---|---|---|
| Turning hooks off: the refusal of a claude start without hooks | 0 | 0 | 0 | D |
| Git commands that rewrite a settings file | 0 | 0 | 0 | P |
| PowerShell | 0 | 2 | 2 | B |
| GitHub reads and network calls | 0 | 1 | 9 | B |
| Scripts listed in external-tools | 0 | 0 | 0 | E |
| Windows paths and the launcher | 0 | 3 | 2 | A |
| Workflow rules | 0 | 0 | 10 | D |
| Installer | 0 | 3 | 14 | I |
| Session state and refusal wording | 0 | 0 | 3 | A |
| Self-test | 0 | 0 | 0 | G |
| Docs | 0 | 0 | 1 | E |
| **Total** | **0** | **9** | **41** | |

Also pending: 7 installer follow-ups from the port (lane I), and one workflow-rule question that may come to the owner, and one docs sentence on what follows from a root reached through a junction, which waits for the installer half of that fix.


Code fixes, one commit each, each with self-test cases that fail before the fix and pass after it:

| Item | Severity | What is wrong |
|---|---|---|

Doc corrections, in one commit:

| Item | Severity | What is wrong |
|---|---|---|
| R1 | from the macOS review | F1 follow-up: more ways to name a protected folder. Holds for every case the macOS review listed, but close variants of the same class still pass; the owner ruled to fix the rule for the whole class, and the Mac is doing that rework on lane/mac-r1-r3. |
| R2 | from the macOS review | F1b follow-up. Holds for every case the macOS review listed, but close variants of the same class still pass; the owner ruled to fix the rule for the whole class, and the Mac is doing that rework on lane/mac-r1-r3. |
| R3 | from the macOS review | F3 follow-up: what the call walker does at its limits. Holds for every case the macOS review listed, but close variants of the same class still pass; the owner ruled to fix the rule for the whole class, and the Mac is doing that rework on lane/mac-r1-r3. |

From the macOS review of F1 to F6, one commit each:
- R5: the check counts in INSTALL.md and in this file.

## Covered by the cross-platform port (1)

| Item | Severity | What is wrong |
|---|---|---|
| F24 | low | PowerShell gets only a plain-text settings check, which no doc describes. |

## Added to this round on 2026-12-18 (2)

These run in parallel lanes, each item with its own test, on GitHub. P1 would change what the README promises, so it is a question for the owner, to be confirmed on a Mac with Claude Code running.

| Item | Severity | What is wrong | Lane |
|---|---|---|---|
| F31 | low | Install, uninstall and reinstall are not exact inverses or transactional. | I: partly fixed in 9324ce4b664b (uninstall takes out only the hooks that run the launcher); install and reinstall are not yet transactional |
| F46 | low | Self-test gap: denied() accepts any deny, the fail-closed internal-error deny included, so a case can pass for the wrong reason. | G, last |

## Plans

1. **Finish this round.** The remaining items run in parallel lanes, each on its own lane/<x> branch, tested on GitHub and merged here one at a time. R1 and R3 go first.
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
   - CI on macos-latest, ubuntu-latest and windows-latest: in place since 2026-12-18; the port makes the Windows run complete.
   - README and INSTALL.md: install steps for each OS and the known differences.
3. **Before anything merges to main:** an independent check of every fix, then the owner's decision.

## Decisions by the owner (2026-12-19)

Taken on the lead's recommendations, after the owner's Mac session reviewed them and counts were made over the owner's own messages on one machine (counts only; no message is quoted anywhere):

- F11, approval words: only a message that asks for a change to settings, hooks, permissions or code-guard counts as approval; a mention, a negation or a question does not. Done in batch 20.
- F11, stop words: a stop word no longer lets Claude stop a running workflow; only a plain go-ahead typed after code-guard's own stop line counts. Done in batch 20.
- F3: an MCP tool's read of a settings file keeps needing approval, because a tool's name does not prove it only reads.
- F6: a declined or cancelled external call will be cleared by the owner's next message (being changed); the in-flight hint for a skill's repeated shell command stays, since Claude Code sends no event when such a command ends.
- Git: a command whose changes can't be told beforehand (a pull, gh pr checkout, an unknown alias or gh extension) stays refused in any repository under the root that could hold a protected file, whether or not it tracks one; the refusal says to fetch first, then merge or rebase, which are checked.
- W3: a TaskStop of a workflow-shaped task id the guard never saw start, in a session with no tasks folder and no live journal naming it, stays refused as possibly a running workflow; the user can still allow it.
