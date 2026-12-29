# bloodline

**Run a Linux program once. Get one HTML file where you can scroll through every
instruction it executed and click any byte to see which bytes of the input it
came from.**

Bloodline is a time-travel debugger for finding and explaining memory-corruption
bugs. It runs an x86-64 program one instruction at a time, records everything
that changes, and tracks how each input byte spreads through registers and
memory. When a byte that came from the input ends up somewhere dangerous — a
return address, a function pointer, the size field of a heap chunk — it says so,
and shows you the exact chain of instructions that carried it there.

The whole recording becomes a single self-contained HTML page. No server, no
install, nothing to run. Open it in a browser.

![bloodline showing a stack buffer overflow](docs/screenshot.png)

In the picture above, a program read 120 bytes into a 64-byte stack buffer.
Bloodline caught the return address being overwritten, followed the `ret` to
`0x4242424242424242` ("BBBBBBBB"), and traced those eight bytes back to
`stdin[72..79]` — the exact offset in the input you would put an address to take
control.

## Why it is different

Most tools tell you *that* something is wrong. ASan prints a stack trace at the
moment of the crash. A fuzzer hands you a crashing input. Bloodline tells you
*how* it happened, byte by byte, and lets you walk backward and forward through
time to see it.

- **Byte-level data flow.** Every byte of memory and every register carries a
  label: the set of input offsets it was computed from. Click a byte, get the
  answer.
- **It does not emulate.** The real program runs on the real CPU. Bloodline only
  predicts *where* each instruction writes, then reads the result back from the
  process. So it can check itself: after every run it compares its model against
  the live process, byte for byte. The example runs all match 100%.
- **One file, no dependencies.** The recorder is C with no libraries beyond libc.
  The viewer is plain JavaScript embedded in the binary. The output is one HTML
  file you can email.

## What it finds

| Finding | What it means |
|---|---|
| `return-hijack` / `return-overwrite` | The input reached a saved return address |
| `call-hijack` | An indirect call or jump goes where the input says |
| `heap-overflow` | A write ran past the end of a heap chunk |
| `use-after-free`, `double-free`, `invalid-free` | Lifetime bugs, with the allocation and free sites |
| `arbitrary-write` | The input chose the address being written to |
| `format-string` | The input is used as a `printf` format |
| `command-injection` | The input reaches `system`, `exec*` |
| `address-leak` | The program printed an address, defeating ASLR |
| `canary-smashed` | A stack guard value was overwritten |

It also records every comparison the program made against the input — which, for
a CTF, often hands you the password or magic bytes it was looking for.

## Build and run

```sh
make
echo -n "hello" | ./bloodline ./your-program
# writes your-program.blood.html and prints a report
```

Requires a C compiler and a Linux x86-64 machine. No other dependencies.

```
usage: bloodline [options] [--] program [args...]
  -i FILE          use FILE as standard input
  -o FILE          where to write the recording
  -n COUNT         stop after COUNT instructions (default 2,000,000)
  -f, --from WHERE start at a function, an address, or "entry" (default: main)
      --files      follow bytes read from files too
      --json FILE  also write the findings as JSON
```

By default bloodline follows standard input and the command-line arguments. Pass
`--files` to follow file contents, `--env` for environment variables.

## How it works

```
 ptrace single-step        shadow memory              one HTML file
┌──────────┐  events  ┌──────────────────┐  trace  ┌───────────────┐
│ record.c │ ───────► │ taint.c detect.c │ ──────► │ report.c      │
│ x86.c    │          │ (labels, lineage │         │ + viewer/*.js │
│ elf.c    │          │  heap, findings) │         └───────────────┘
└──────────┘          └──────────────────┘
```

- **`src/x86.c`** — an x86-64 decoder written from scratch. It knows, for every
  instruction, which operands are read, which are written, and how data flows
  between them. It is checked against `objdump` over 1.7 million instructions
  from real system libraries; every length matches and 99.9% of the text is
  identical.
- **`src/record.c`** — drives the program with `ptrace`, single-stepping, and
  writes down every change to registers and memory. Registers live at addresses
  below 4096 in the same space as memory, so "who wrote this byte" is one
  question for both.
- **`src/taint.c`** — the shadow memory. Labels are interned sorted range lists;
  unions are memoised. This is what makes clicking a byte instant.
- **`src/detect.c`** — watches the recording as it is made and writes the
  findings, each with the step to look at and the byte to trace.
- **`viewer/`** — the time-travel interface. The trace is an undo log, so moving
  through time is applying or undoing writes.

See [docs/DESIGN.md](docs/DESIGN.md) for the design decisions and what is not
covered.

## Limits

Single-threaded programs only (the first thread is followed). 64-bit x86 Linux.
The decoder models data flow for the general, SSE and AVX2 instruction sets;
AVX-512 vector lanes are tracked coarsely. Bloodline is an analysis tool for
programs you are allowed to test — your own, or ones in a lab or CTF.

## License

MIT. See [LICENSE](LICENSE).
