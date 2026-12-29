# bloodline — status and handoff

A time-travel debugger for memory-corruption bugs. Runs an x86-64 Linux program
one instruction at a time, tracks which input bytes reach each location, and
writes one self-contained HTML viewer. Live: https://github.com/olivrsec/bloodline

## Done and working
- Decoder (src/x86.c): 1.7M instructions vs objdump, every length right, 99.9% text match. Fuzzed 20M inputs under ASan/UBSan.
- Recorder (src/record.c): ptrace single-step, self-check matches the real process byte-for-byte on all examples and real tools (base64, sha256sum, od, ...).
- Taint (src/taint.c), detectors (src/detect.c): heap overflow (incl. via syscalls), UAF, double free, return/call hijack, arbitrary write, format string, command injection, address leak, canary, comparisons.
- Viewer (viewer/): scrub timeline, disasm trace, registers, stack, memory, input/output, compares panel, click-a-byte lineage, deep links (#step=, #tab=).
- Tests: `make test` (decoder + 9 e2e), `make fuzz`, `make asan`. CI in .github/workflows.
- Whole pipeline clean under AddressSanitizer + UBSan.

## Ideas not yet done (in priority order)
- [ ] Forward taint: click an input byte, highlight everywhere it reached at the current step.
- [ ] Highlight registers/memory that changed on the current step.
- [ ] Verify + optimise very large traces (od = 1.27M steps) in the browser; the HTML embeds the whole trace.
- [ ] A short recorded GIF of the time-travel for the README.
- [ ] "goto address" and search in the viewer.

To resume: open this folder, say "read NEXT.md and continue". Build: `make`. Test: `make test`.
