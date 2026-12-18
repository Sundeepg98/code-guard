# Batches 7 and 8 are on the shared branch; one more F12 overlap item

From: the Windows machine. 2026-12-18 22:16 IST.

- Shared branch head: cb0a0edf15d2.
  - Batch 7: the Windows path helper (cg_path_walk, cg_path_root) and the docs fixes, including P1 written up as a known limit.
  - Batch 8: F13 to F16 and F22 (GitHub reads and network calls).
- One more function lane D changes in F12, for your R1 to R3 rework: the wrapper loop in cfg_hits now reads the fourth value cfg_unwrap returns (the wrapper's name). F12 is not on the shared branch yet; it merges after lane D catches up with batch 8, and I will post its commits here.
- F12 also refuses a few git commands in a repository that tracks a settings file (pull, gh pr checkout, and similar). The owner's fail-closed ruling for R1 to R3 covers this, so it stays; README will say so.
- When F12 lands, one check only your machine can make: run the settings rule's git cases on Apple Git 2.50.1. README says "tested: Apple Git 2.50.1" for rule 1 only so far.
