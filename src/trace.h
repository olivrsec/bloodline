/* The recording: an append-only log of everything that happened.
 *
 * "State at step t" is the state just before instruction t runs, so a write made
 * by instruction t is visible from t+1. Addresses below 4096 are registers. */
#ifndef BL_TRACE_H
#define BL_TRACE_H
#include "x86.h"

#define PAGE 4096u
#define NONE UINT32_MAX

typedef struct { Map idx; VEC(u8 *) pages; size_t unit; } Pages; /* sparse memory */
u8 *pages_get(const Pages *p, u64 addr);  /* page holding addr, or NULL */
u8 *pages_make(Pages *p, u64 addr);

typedef struct { u64 pc; Insn in; u8 bytes[15]; bool mapped; } Code;
typedef struct { u64 addr; u32 step, len, off; } Write;       /* off: into data */
typedef struct { u64 addr; u32 step, len, label; } TaintRun;
typedef struct { u64 addr; u32 off; } Baseline;               /* one page at first touch */

typedef enum { F_COPY, F_MIX, F_REV, F_SOURCE } FlowKind;
typedef struct { u64 addr; u16 len; } Span;
typedef struct { u64 dst; u32 step; u16 len; u8 kind, nsrc; Span src[3]; } Flow;

typedef struct { u32 lo, hi; } Range; /* input bytes lo..hi-1 */
typedef struct { u32 off; u16 n; } Label;

typedef struct { char *name; } Source;
/* Input bytes base..base+len-1 came from `src` at `srcoff`, and landed at addr. */
typedef struct { u64 addr; u32 src, srcoff, base, len, step; } Chunk;

typedef struct { u32 step, end, depth, name; u64 target; bool hijacked; } Call;
typedef struct { u32 step, name; i64 ret; u64 arg[6]; } Sys;
typedef struct { u32 step, freed, site; u64 ptr, size; } Chunkh; /* heap chunk */
typedef struct { u32 step; u64 a, b; u8 size, taken, fn; u32 la, lb; char *sa, *sb; } Cmp;

typedef struct {
    u32 step, at;       /* the instruction, and the state its evidence is in */
    u8 severity;        /* 3 critical, 2 high, 1 note */
    const char *kind;   /* stable identifier, e.g. "return-hijack" */
    char *title, *detail;
    u64 loc; u16 len;   /* where to start the lineage */
    u32 label, cause;   /* cause: the step to look at, or NONE */
} Finding;

typedef struct { u64 lo, hi; char *name; char perm[5]; } Region;

typedef struct {
    VEC(Code) code;
    VEC(u32) steps;               /* index into code */
    VEC(Write) writes;
    VEC(TaintRun) taints;
    VEC(Baseline) base;
    Buf data;                     /* bytes of writes and baselines */
    VEC(Flow) flows;
    VEC(Label) labels;            /* 0 is the empty set */
    VEC(Range) ranges;
    VEC(Source) sources;
    VEC(Chunk) chunks;
    Buf input;                    /* every input byte, in order of arrival */
    VEC(Call) calls;
    VEC(Sys) syscalls;
    VEC(Chunkh) heap;
    VEC(Cmp) cmps;
    VEC(Finding) findings;
    VEC(Region) regions;
    VEC(char *) names;
    Buf output;
    Pages mem;                    /* model of registers and memory */
    Pages shadow;                 /* u32 label per byte */

    char *program, *cmdline, *ended;
    int signal, exit_code;
    u64 fault_addr;
    bool truncated, threads;
    /* Self checks: see DESIGN.md. */
    u64 checked_bytes, wrong_bytes, wrong_regs, unknown_insns;
    double seconds;
} Trace;

/* An operand with its address worked out. */
typedef struct { u64 addr; u16 size; u8 rw, op; } Ref;
typedef struct {
    u32 step;
    const Code *code;
    Ref ref[8];
    int nref;
    u64 next; /* pc after the step */
} Ctx;

u32 name_id(Trace *t, const char *s);
void model_read(const Trace *t, u64 addr, void *out, size_t n);
u64 model_u64(const Trace *t, u64 addr);
#define reg_u64(t, r) model_u64(t, GPR(r))

/* taint.c */
void taint_init(Trace *t);
u32 label_union(Trace *t, u32 a, u32 b);
u32 taint_get(const Trace *t, u64 addr);             /* label of one byte */
u32 taint_span(Trace *t, u64 addr, size_t n);        /* union over a span */
size_t taint_count(const Trace *t, u64 addr, size_t n); /* tainted bytes in a span */
void taint_clear(Trace *t, u32 step, u64 addr, size_t n);
void taint_source(Trace *t, u32 step, u32 src, u32 srcoff, u64 addr, const u8 *p, size_t n);
void taint_step(Trace *t, const Ctx *c); /* called before the model takes the writes */
void label_text(const Trace *t, u32 label, Buf *out); /* "stdin[72..79]" */

/* detect.c */
void detect_init(Trace *t);
void detect_before(Trace *t, const Ctx *c);
void detect_after(Trace *t, const Ctx *c);
void detect_syscall(Trace *t, u32 step, u64 nr, const u64 arg[6], i64 ret);
void detect_memwrite(Trace *t, u32 step, u64 addr, u64 n); /* the kernel wrote this range */
void detect_end(Trace *t);

/* symbols, from elf.c */
const char *sym_at(u64 pc, u64 *off);    /* function holding pc, or NULL */
const char *sym_exact(u64 pc);           /* function starting at pc, or NULL */
const Region *region_of(const Trace *t, u64 addr);
void describe_addr(const Trace *t, u64 addr, char *out, size_t cap);
bool in_program(const Trace *t, u64 pc); /* the program itself, not a library */

/* output */
/* Follow one byte back to the input, starting from the state at `at`. */
void lineage_print(const Trace *t, u32 at, u64 addr, FILE *f, const char *indent);
void report_text(const Trace *t, FILE *f, bool color);
void report_json(const Trace *t, Buf *b);
void report_html(const Trace *t, const char *path);
#endif
