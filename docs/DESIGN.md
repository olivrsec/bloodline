# Design

Bloodline records one run of a Linux x86-64 program, one instruction at a time,
and answers a single question about it: **which input bytes ended up here, and how?**

## Pipeline

```
 ptrace single-step        shadow memory              one HTML file
┌──────────┐  events  ┌──────────────────┐  trace  ┌───────────────┐
│ record.c │ ───────► │ taint.c detect.c │ ──────► │ html.c        │
│ x86.c    │          │ (labels, lineage │         │ + viewer/*.js │
│ elf.c    │          │  heap, findings) │         └───────────────┘
└──────────┘          └──────────────────┘
```

## Decisions

**One address space.** Registers live at addresses below 4096 in the same space as
memory. A register write, a memory write and a taint change are therefore the same
kind of event, and "who wrote this last" is one query for all of them.

**Undo log, no snapshots.** The trace is a list of writes. The viewer computes the
old bytes once while loading, then moves in either direction by applying or undoing
writes. A jump across the whole trace is a linear pass over typed arrays.

**The processor is the source of truth.** Bloodline does not emulate. The decoder only
predicts *where* an instruction writes; the bytes are read back from the process. That
gives two checks on every run: a register that changed without being predicted is a
decoder bug, and at the end every page the trace knows about is compared with the
real memory of the process.

**Labels are sets of input offsets**, kept as interned, sorted range lists. Union is
memoised. A set that needs more than 16 ranges is widened by closing its smallest gap,
so a label may claim too much but never too little.

**Data flow only.** `if (input[0] == 'A') x = 1;` does not taint `x`. Tainted branches
are recorded separately, as comparisons.

**No dependencies.** `make` needs a C compiler. The viewer is plain JavaScript with no
build step, embedded in the binary.

## Not covered

Threads and child processes (only the first thread is followed), memory shared with
other processes, 32-bit programs, AVX-512 data flow at byte precision.
