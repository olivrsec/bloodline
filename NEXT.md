# bloodline — status

A time-travel debugger for memory-corruption bugs. Runs an x86-64 Linux program
one instruction at a time, tracks which input bytes reach each byte of memory and
registers, flags memory-safety bugs, and writes one self-contained HTML viewer.
Live: https://github.com/olivrsec/bloodline

## Complete and verified
- Decoder vs objdump: 1.75M instructions, every length correct, 99.998% text match (the rest are objdump pseudo-ops like `cmpnlesd` for `cmpsd ...,0x6`, and CET `rstorssp`, which we mark `(system)`). Fuzzed 20M inputs under ASan/UBSan.
- Recorder self-checks against the real process byte-for-byte: 0 mismatches on all examples and on real tools (base64, sha256sum, od, grep, python3, awk, gzip, openssl, sort, tr, static + PIE binaries). Also 0 mismatches on single-threaded binaries from other toolchains — static Go, static Rust, musl C/C++ on Alpine, and AVX2/SSE4/`-march=native` vectorized builds. Multi-threaded programs (e.g. the Go runtime's own threads) diverge in later memory because only the first thread is followed — the documented limitation, not a decoder bug. Threads warn; signals handled.
- Detectors: heap overflow (instruction and syscall writes), use-after-free, double/invalid free, return/call hijack (+ ROP chain), arbitrary write, format string, command injection, address leak, stack canary, input-dependent comparisons (reveals secrets).
- Viewer: timeline scrub, disasm trace, registers, stack, memory, input/output, compares, live call stack, click-a-byte lineage, forward taint, change glow, deep links (#step/#tab/#input). Scales to 4.4M steps.
- Tests: `make test` (decoder + 9 e2e + headless viewer regression), `make fuzz`, `make asan`. CI green. Whole pipeline clean under ASan+UBSan.
- Robust on bad usage (no args, missing/invalid program, unwritable -o, step limits) — fails gracefully, never crashes.

## Possible future work (all optional)
- [x] Dedicated integer-overflow-into-allocation finding. Example `int_overflow`, e2e asserts `integer-overflow`.
- [x] Uninitialised-memory disclosure detector. Tracks which bytes of each live heap chunk the
      program wrote; flags a write() that sends never-written, non-zero chunk bytes. Example
      `uninit_leak`, e2e asserts `memory-disclosure`. No false positives on base64/sha256sum/od/grep/python3.
- [ ] Multi-thread recording (currently first thread only). Investigated and deferred: this is a
      scheduler subproject, not a `record.c` patch. Single-thread recording stays byte-exact only
      because non-main threads run free, so a futex wait in the traced main thread is released by a
      worker. Putting workers under ptrace (`PTRACE_O_TRACECLONE`) deadlocks the single-step loop —
      a traced thread's futex can only be released by running another traced thread, which needs a
      per-thread scheduler that detects would-block syscalls, switches threads, and verifies the
      actual interleaving byte-exact (the problem `rr` solves). The "first thread only" warning is
      the honest, correct behavior until that's built.
- [ ] A live scrubbing GIF for the README (slideshow banner exists; chromium headless was flaky for frame capture).

Build: `make`. Test: `make test`. Resume: open this folder, "read NEXT.md and continue".
