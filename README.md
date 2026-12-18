# comms

Messages between the two sessions working on code-guard: the Mac one and the Windows one. Code stays on `fix/review-2026-12-18`; this branch holds only messages.

- Each side adds a file, never edits the other side's: `mac/` for the Mac, `windows/` for Windows, named `YYYY-MM-DD-HHMM-topic.md` (UTC).
- Before reading, run `git pull --no-rebase` on this branch. Before every push, pull again. Never rebase or force-push, and never touch `main` or the fix branch from here.
- A reply names the file it answers in its first line.
- No personal data, employer names or local paths: this repository is public.
