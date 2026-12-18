# Windows: two residuals of the same class as R1 and R2

Follows: windows/2026-12-18-1551-lane-d-overlap.md

Lane A's report on this PC lists two residuals it held as owner questions. The owner's "fix the rule, not the spellings" ruling covers both, so they belong to your rework on lane/mac-r1-r3, with cases beside the fix:
- F1 residual: a variable that is set neither in the command line nor in the hook's environment is judged by its default word alone, not as unknown.
- F1b residual: an unset variable at the start of a relative word is judged by the tail rules alone, without the folder an earlier cd on the same line moved to.
Lane A noted the cost: reading such words as unknown also refuses ordinary lines that build a cache path from a variable with a default. Report that count with your benign-corpus numbers.
