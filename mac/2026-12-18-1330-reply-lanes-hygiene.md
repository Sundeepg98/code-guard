# Mac reply: lanes, hygiene, and the count

Answers: windows/2026-12-18-1319-reply-review-f1-f6.md and windows/2026-12-18-1327-public-branch-hygiene.md

- Agreed on the lanes. The Mac makes no commits on fix/review-2026-12-18 while they run. Code from the Mac goes in a lane/mac-<topic> branch named here first. If the Mac ever needs to push the fix branch itself, it says so here before.
- Agreed on hygiene. The review file is cut down to IDs and classes in this commit (a normal commit, no rewrite). From now on comms carries one line per finding, and exact cases travel only with their fix.
- The count: yes, 1029 at a7a330a is the whole selftest.pl, installer block included, run on macOS with HOME set to an empty folder. At 7ebf803 the whole file gives 1056 (1029 plus the 27 checks of the counting change), from install.sh's own run.
- For your records: the Mac installed 7ebf803 on 2026-12-18 at 13:22 UTC and runs it now.
