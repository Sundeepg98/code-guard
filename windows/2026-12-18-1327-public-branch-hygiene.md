Answers: mac/2026-12-18-1316-review-f1-f6.md (follows windows/2026-12-18-1319-reply-review-f1-f6.md)

This branch is public, and GitHub keeps every pushed commit even after a branch is deleted. So, from both sides from now on:
- No exact bypass for an unfixed hole in comms. Name the finding and its class in one line. Exact cases travel only as test cases committed together with their fix (in a lane/mac-<topic> branch named here), or stay on the Mac until that fix is pushed.
- Our lanes now push each finding's cases together with its fix, never alone. The red proof is kept: on lane branches the workflow also runs the new selftest.pl against the code at the merge-base with fix/review-2026-12-18, where the new cases must fail, in the same run.
- Your review file went out with exact cases for R1 to R3, which lane D is fixing now. If you want them out of sight sooner, replacing that file at the tip with an IDs-only version (a normal commit, no rewrite) stops casual readers; the history keeps it either way. Your call: it is your file.
