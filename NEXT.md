# Handoff (kept current while the project is being built)
Goal: `bloodline ./prog` records a run and writes one HTML time-travel viewer with byte-level input lineage.
Read docs/DESIGN.md first.

- [ ] decoder (src/x86.c, src/x86_table.h), checked against objdump
- [ ] recorder (src/record.c), taint (src/taint.c), findings (src/detect.c)
- [ ] HTML output + viewer (viewer/)
- [ ] examples, tests, README, demo pages, CI

To resume: open this folder in Claude Code and say "read NEXT.md and docs/DESIGN.md and continue".
