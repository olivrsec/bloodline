# Using bloodline with an AI agent

This file tells a coding/hacking agent (Claude Code, Cursor, etc.) how to drive
bloodline. Humans: see [README.md](README.md).

## What it is

bloodline runs a Linux x86-64 program once, records every instruction, tracks
which input bytes reach each byte of memory/registers (taint), flags
memory-corruption bugs, and writes one self-contained HTML time-travel viewer.
It **really executes the target program**, so treat the target as untrusted.

## When to reach for it

- Reverse a crackme / "find the password or flag" challenge: the **Compares**
  panel records every input-dependent comparison, revealing secrets even when
  they are decoded at run time (often invisible to `strings`).
- Explain why a program crashes on some input, or find a memory-corruption bug.

Only works on **64-bit x86-64 Linux ELF** binaries. It refuses 32-bit/other
with a clear message — for those, use objdump/gdb/Ghidra instead. Not for
Windows, ARM, scripts, or heavily threaded programs (only the first thread is
recorded).

## Safety: run untrusted binaries in a sandbox

Because bloodline executes the target, run unknown CTF/download binaries in a
throwaway container with no network and only the working directory mounted:

```sh
docker run --rm -i --network none --cap-drop ALL --security-opt no-new-privileges \
  -v "$PWD":/w -w /w ubuntu:24.04 /w/bloodline --json out.json -o out.html ./target
```

(Build a static `bloodline` with `make LDFLAGS=-static` so it runs in any image.)
Trusting your own freshly compiled source? You can run it directly.

## How to run it

```sh
make
printf 'guess' | ./bloodline ./program          # writes program.blood.html
printf 'guess' | ./bloodline --json out.json -o out.html ./program
```

Flags an agent will want:

- `--json FILE` — machine-readable `comparisons` and `findings`. Read the
  `comparisons[]`: each `{a, b, equal, fn}` is one check; `b` is usually the
  expected value (e.g. the password). `fn:true` = string compare.
- `-o FILE` — the HTML viewer; `--no-html` to skip it.
- `-q` — no terminal report. `-n N` — stop after N instructions.
- `--from WHERE` — start at a function/address (default `main`).

Exit status: `0`, `1` when a critical finding was found, `2` on error.

## Two techniques that work well

1. **Hidden/decoded password:** run with any wrong guess, read `b` from the
   Compares panel.
2. **Byte-by-byte check** (comparison stops at the first wrong char): recover the
   password one character at a time — feed a guess, read the expected first byte,
   prepend it, repeat.

Use only on binaries you are authorized to analyze.
