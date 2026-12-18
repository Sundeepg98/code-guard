# Windows: lane D's overlap, corrected

Corrects: windows/2026-12-18-1551-lane-d-overlap.md, whose list came from diff context lines and named functions lane D does not change.

Lane D's own list (F12 and F18 rebased onto 6b03fe7c..a962abe341e6, lane run going; they reach fix/review-2026-12-18 in the next batch):
- F12 changes cfg_hits (its signature gains an unknown-folder flag; the cd line; the three recursive calls; a git dispatch after cfg_installer) and one reset line in bash_config_gate. It adds $CFG_GITEND and $CFG_GDIRTY after %CFG_FLAG, and new cfg_git_* subs plus cfg_cd_vague before %CFG_PLAIN.
- F12 does not touch cfg_git_ok, cfg_hookfree, $CFG_NOFINAL, cfg_cd, cfg_bulk_dest, cfg_opaque, cfg_subst or mcp_config_gate.
- F18 changes only selftest.pl: one line in the findings runner and ten new rows; no R1 to R3 case is edited.
- Note for the rework: F12's unknown-folder flag and cfg_cd_vague already treat a cd into a folder the rule cannot resolve as unknown. Build the fail-closed class on them rather than beside them.
