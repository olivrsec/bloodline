# bloodline — status

A time-travel debugger for memory-corruption bugs. Runs an x86-64 Linux program
one instruction at a time, tracks which input bytes reach each byte of memory and
registers, flags memory-safety bugs, and writes one self-contained HTML viewer.
Live: https://github.com/olivrsec/bloodline

## Complete and verified
- Decoder vs objdump: 1.7M instructions, every length correct, 99.9%+ text match. Fuzzed 20M inputs under ASan/UBSan.
- Recorder self-checks against the real process byte-for-byte: 0 mismatches on all examples and on real tools (base64, sha256sum, od, grep, python3, awk, static + PIE binaries). Threads warn (first thread followed); signals handled.
- Detectors: heap overflow (instruction and syscall writes), use-after-free, double/invalid free, return/call hijack (+ ROP chain), arbitrary write, format string, command injection, address leak, stack canary, input-dependent comparisons (reveals secrets).
- Viewer: timeline scrub, disasm trace, registers, stack, memory, input/output, compares, live call stack, click-a-byte lineage, forward taint, change glow, deep links (#step/#tab/#input). Scales to 4.4M steps.
- Tests: `make test` (decoder + 9 e2e + headless viewer regression), `make fuzz`, `make asan`. CI green. Whole pipeline clean under ASan+UBSan.
- Robust on bad usage (no args, missing/invalid program, unwritable -o, step limits) — fails gracefully, never crashes.

## Possible future work (all optional)
- [ ] Dedicated integer-overflow-into-allocation finding (the consequent heap overflow is already caught).
- [x] Uninitialised-memory disclosure detector. Tracks which bytes of each live heap chunk the
      program wrote; flags a write() that sends never-written, non-zero chunk bytes. Example
      `uninit_leak`, e2e asserts `memory-disclosure`. No false positives on base64/sha256sum/od/grep/python3.
- [ ] Multi-thread recording (currently first thread only).
- [ ] A live scrubbing GIF for the README (slideshow banner exists; chromium headless was flaky for frame capture).

Build: `make`. Test: `make test`. Resume: open this folder, "read NEXT.md and continue".
