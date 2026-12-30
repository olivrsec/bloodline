/* Watches the recording as it is made and writes down what matters to somebody
 * hunting a memory bug. Nothing here changes the trace. */
#include "elf.h"
#include "trace.h"
#include <ctype.h>
#include <signal.h>
#include <stdarg.h>

enum { NOTE = 1, HIGH = 2, CRITICAL = 3 };

typedef struct { u64 slot, ret; u32 call; bool reported; } Frame;
typedef struct { u64 addr; u32 step; bool reported; } Canary;

static VEC(Frame) stack;
static VEC(Canary) canaries;
static Map granule;            /* 16 bytes of heap -> chunk */
static Map once;               /* (kind, place) already reported */
static size_t seen_writes;
static int last_cmp = -1;      /* waiting for its conditional jump */
static struct { int kind; u64 sp, ptr, size; u32 step, site; bool active, zeroed; } alloc;
static struct { u64 sp; u32 cmp; bool active; } strcmp_call;
static u32 hijacks, hijack_finding;
static u32 phase;              /* 0 before the instruction ran, 1 after */
static size_t fresh;           /* findings below this have their final label */
static Buf chain;

enum { A_MALLOC = 1, A_FREE, A_REALLOC };

static char *text(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static char *text(const char *fmt, ...) {
    char b[1600];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(b, sizeof b, fmt, ap);
    va_end(ap);
    return xstrdup(b);
}

static const char *label_str(Trace *t, u32 l) { /* valid for a few calls */
    static Buf b[4];
    static int turn;
    Buf *o = &b[turn++ & 3];
    o->len = 0;
    label_text(t, l, o);
    return (const char *)o->data;
}

static const char *where(Trace *t, u64 pc) {
    static char b[4][300];
    static int turn;
    char *o = b[turn++ & 3];
    describe_addr(t, pc, o, 300);
    return o;
}

void describe_addr(const Trace *t, u64 a, char *out, size_t cap) {
    u64 off = 0;
    const char *s = a >= PAGE ? sym_at(a, &off) : NULL;
    const Region *r = region_of(t, a);
    if (s && off) snprintf(out, cap, "%s+0x%llx", s, (unsigned long long)off);
    else if (s) snprintf(out, cap, "%s", s);
    else if (r && r->name[0] == '/') {
        const Region *first = r;
        while (first > t->regions.data && !strcmp(first[-1].name, r->name)) first--;
        snprintf(out, cap, "%s+0x%llx", strrchr(r->name, '/') + 1, (unsigned long long)(a - first->lo));
    } else if (r && r->name[0]) snprintf(out, cap, "0x%llx %s", (unsigned long long)a, r->name);
    else snprintf(out, cap, "0x%llx", (unsigned long long)a);
}

static Finding *report(Trace *t, u32 step, int sev, const char *kind, u64 loc, u16 len, u32 cause,
                       char *title, char *detail) {
    Finding f = {.step = step, .at = step + phase, .severity = (u8)sev, .kind = kind, .title = title, .detail = detail,
                 .loc = loc, .len = len, .label = taint_span(t, loc, len), .cause = cause};
    vec_push(&t->findings, f);
    return &t->findings.data[t->findings.len - 1];
}

static bool first_time(const char *kind, u64 place) {
    u64 k = place * 31;
    while (*kind) k = k * 131 + (u8)*kind++;
    if (map_get(&once, k)) return false;
    map_put(&once, k, 1);
    return true;
}

/* A string as the program sees it, printable. */
static char *string_at(const Trace *t, u64 a, size_t max) {
    Buf b = {0};
    for (size_t i = 0; i < max; i++) {
        const u8 *p = pages_get(&t->mem, a + i);
        u8 c = p ? p[(a + i) % PAGE] : 0;
        if (!c) break;
        if (isprint(c)) buf_put(&b, &c, 1);
        else buf_printf(&b, "\\x%02x", c);
    }
    buf_put(&b, "", 1);
    return (char *)b.data;
}
static size_t length_at(const Trace *t, u64 a, size_t max) {
    size_t n = 0;
    for (const u8 *p; n < max && (p = pages_get(&t->mem, a + n)) && p[(a + n) % PAGE]; n++) {}
    return n;
}

/* The bytes at a are input bytes k, k+1, k+2...: a value copied straight in. */
static bool verbatim(const Trace *t, u64 a, int n) {
    u32 first = 0;
    for (int i = 0; i < n; i++) {
        const Label *l = &t->labels.data[taint_get(t, a + (u64)i)];
        if (l->n != 1) return false;
        Range r = t->ranges.data[l->off];
        if (r.hi != r.lo + 1) return false;
        if (!i) first = r.lo;
        if (r.lo != first + (u32)i) return false;
    }
    return true;
}

void detect_init(Trace *t) { seen_writes = t->writes.len; }

/* Recent tainted size-computations that dropped high bits (a 32-bit multiply,
 * shift or add that wrapped). Keyed by the truncated value so an allocation that
 * uses it can be linked back. */
static struct { u64 trunc, full; u32 step; } lossy[16];
static unsigned lossy_n;

static void note_lossy(u64 trunc, u64 full, u32 step) {
    lossy[lossy_n++ % 16] = (typeof(lossy[0])){trunc, full, step};
}

/* An allocation of `size` whose value came from a wrap: find the match. */
static bool overflowed_size(u64 size, u32 step, u64 *full) {
    for (unsigned i = 0; i < 16; i++)
        if (lossy[i].full && lossy[i].trunc == size && step - lossy[i].step < 4000) {
            *full = lossy[i].full;
            return true;
        }
    return false;
}

/* Watch size arithmetic: a tainted op on a <=4-byte result that loses high bits. */
static void watch_arith(Trace *t, const Ctx *c) {
    const Insn *in = &c->code->in;
    if (!c->nref || in->op[0].type != O_REG || in->op[0].size > 4) return;
    const Ref *d = NULL;
    for (int i = 0; i < c->nref; i++) if (c->ref[i].op == 0) d = &c->ref[i];
    if (!d || !taint_count(t, d->addr, d->size)) return;
    int bits = d->size * 8;
    u64 mask = bits == 32 ? 0xffffffffULL : (1ULL << bits) - 1;
    u64 before = model_u64(t, d->addr) & mask, full = 0;
    if (!strcmp(in->mn, "shl") || !strcmp(in->mn, "sal")) {
        unsigned n = in->op[1].type == O_IMM ? (unsigned)in->op[1].imm & (bits - 1) : (u8)reg_u64(t, RCX) & (bits - 1);
        if (!n || !(before >> (bits - n))) return;        /* no high bit lost */
        full = before << n;
    } else if (!strcmp(in->mn, "imul") || !strcmp(in->mn, "mul")) {
        if (in->nops < 2) return;                          /* one-operand form keeps the top in rdx */
        u64 x = before, y = in->op[in->nops - 1].type == O_IMM
                               ? (u64)in->op[in->nops - 1].imm
                               : model_u64(t, c->ref[c->nref - 1].addr) & mask;
        if (in->nops == 3) x = model_u64(t, c->ref[1].addr) & mask; /* imul dst, src, imm */
        full = x * y;
        if (full <= mask) return;
    } else if (!strcmp(in->mn, "add")) {
        u64 y = in->op[1].type == O_IMM ? (u64)in->op[1].imm : model_u64(t, c->ref[c->nref - 1].addr) & mask;
        full = before + y;
        if (full <= mask) return;
    } else {
        return;
    }
    note_lossy(full & mask, full, c->step);
}

/* ------------------------------------------------------------------ heap -- */

/* Evidence for a bad write is the state after it. */
static void after_write(Trace *t, bool write) {
    if (write) t->findings.data[t->findings.len - 1].at++;
}

static Chunkh *chunk_of(Trace *t, u64 a) {
    u32 *i = map_get(&granule, a >> 4);
    return i ? &t->heap.data[*i] : NULL;
}

static void heap_access(Trace *t, const Ctx *c, u64 a, u32 size, bool write) {
    Chunkh *h = chunk_of(t, a), *prev = chunk_of(t, a - 16);
    if (prev && prev != h && a >= prev->ptr && a + size <= prev->ptr + prev->size) h = prev;
    if (!h && prev && a >= prev->ptr) h = prev; /* just past the last chunk */
    if (!h) return;
    const char *verb = write ? "written" : "read";
    u32 id = (u32)(h - t->heap.data);
    bool inside = a >= h->ptr && a < h->ptr + (h->size ? h->size : 1);
    if (inside && h->freed != NONE) {
        if (!first_time(write ? "uaf-w" : "uaf-r", id)) return;
        report(t, c->step, write ? CRITICAL : HIGH, "use-after-free", a, (u16)size, h->freed,
               text("Freed memory %s at %s", verb, where(t, c->code->pc)),
               text("The %llu-byte chunk at 0x%llx was allocated at step %u and freed at step %u. "
                    "This instruction still uses it, at offset %llu.",
                    (unsigned long long)h->size, (unsigned long long)h->ptr, h->step, h->freed,
                    (unsigned long long)(a - h->ptr)));
        after_write(t, write);
        return;
    }
    if (h->freed != NONE) return;
    bool past = a + size > h->ptr + h->size;
    if (a < h->ptr) { /* the header: blame the chunk in front, if there is one */
        if (prev && prev != h && prev->freed == NONE) h = prev, past = true, id = (u32)(h - t->heap.data);
        else past = false;
        if (!past && !write) return;
    }
    if (!past && a >= h->ptr) return;
    if (!first_time(write ? "oob-w" : "oob-r", id)) return;
    i64 by = (i64)(a - (h->ptr + h->size));
    report(t, c->step, write ? CRITICAL : HIGH, "heap-overflow", a, (u16)size, h->step,
           text("Heap chunk overrun: %s past its end at %s", verb, where(t, c->code->pc)),
           text("The chunk at 0x%llx is %llu bytes long. This access is at 0x%llx, %lld bytes past the end%s.",
                (unsigned long long)h->ptr, (unsigned long long)h->size, (unsigned long long)a,
                (long long)(by < 0 ? 0 : by), write ? ", where the next chunk's size field and data live" : ""));
    after_write(t, write);
}

/* Which bytes of each live chunk the program has written since it was allocated.
 * Output of never-written, non-zero bytes leaks leftover heap data (Heartbleed). */
typedef struct { u8 *bits; u64 size; u8 mode; } Init; /* mode: 0 track, 1 all-defined, 2 skip */
static VEC(Init) inited;
#define INIT_MAX (1u << 20)     /* don't bitmap chunks bigger than this */
#define LEAK_MIN 8              /* ignore shorter uninitialised runs */

static void init_new(u64 size, u8 zeroed, u64 defined_prefix) {
    Init in = {.size = size};
    if (zeroed) in.mode = 1;
    else if (size > INIT_MAX) in.mode = 2;
    else {
        in.bits = xcalloc((size + 7) / 8 + 1, 1);
        for (u64 i = 0; i < defined_prefix && i < size; i++) in.bits[i >> 3] |= (u8)(1u << (i & 7));
    }
    vec_push(&inited, in);
}

static void init_write(Trace *t, u64 a, u64 size) {
    Chunkh *h = chunk_of(t, a);
    if (!h || h->freed != NONE || a < h->ptr) return;
    u32 id = (u32)(h - t->heap.data);
    if (id >= inited.len) return;
    Init *in = &inited.data[id];
    if (in->mode || !in->bits) return;
    for (u64 i = a - h->ptr; i < a - h->ptr + size && i < in->size; i++)
        in->bits[i >> 3] |= (u8)(1u << (i & 7));
}

static bool init_has(const Init *in, u64 off) {
    if (in->mode == 1) return true;                       /* calloc: all zero */
    if (in->mode == 2 || !in->bits || off >= in->size) return true; /* untracked -> assume defined */
    return in->bits[off >> 3] & (1u << (off & 7));
}

static void heap_new(Trace *t, u64 ptr, u64 size, u8 zeroed, u64 defined_prefix) {
    Chunkh h = {.step = alloc.step, .freed = NONE, .site = alloc.site, .ptr = ptr, .size = size};
    if (taint_count(t, GPR(RAX), 8) >= 4)
        report(t, (u32)t->steps.len - 1, CRITICAL, "heap-pointer-control", GPR(RAX), 8, alloc.step,
               text("malloc returned an address that came from the input"),
               text("malloc(%llu) returned %s. The allocator's free list was overwritten with %s, so the "
                    "program will now treat a chosen address as its own memory.",
                    (unsigned long long)size, where(t, ptr), label_str(t, taint_span(t, GPR(RAX), 8))));
    vec_push(&t->heap, h);
    init_new(size, zeroed, defined_prefix);
    if (size > 1 << 26) return;
    for (u64 a = (ptr - 16) >> 4; a <= (ptr + size + 7) >> 4; a++) {
        u32 *old = map_get(&granule, a);
        /* The granule after our end belongs to a live neighbour's header. */
        if (old && a > (ptr + (size ? size - 1 : 0)) >> 4 && t->heap.data[*old].freed == NONE) continue;
        map_put(&granule, a, (u32)t->heap.len - 1);
    }
}

static void heap_free(Trace *t, u64 ptr, u32 step) {
    if (!ptr) return;
    Chunkh *h = NULL;
    for (size_t i = t->heap.len; i-- && !h;)
        if (t->heap.data[i].ptr == ptr) h = &t->heap.data[i];
    if (h && h->freed == NONE) { h->freed = step; return; }
    if (!first_time("free", ptr)) return;
    if (h)
        report(t, step, CRITICAL, "double-free", GPR(RDI), 8, h->freed,
               text("Double free of 0x%llx", (unsigned long long)ptr),
               text("This %llu-byte chunk was already freed at step %u. Freeing it again puts it on the free "
                    "list twice, so two later allocations can share the same memory.",
                    (unsigned long long)h->size, h->freed));
    else if (t->heap.len)
        report(t, step, CRITICAL, "invalid-free", GPR(RDI), 8, NONE,
               text("free() of an address malloc never returned"),
               text("0x%llx is %s.", (unsigned long long)ptr, where(t, ptr)));
}

/* -------------------------------------------------------- function entry -- */

static bool any_of(const char *s, const char *const *list) {
    for (; *list; list++) if (!strcmp(s, *list)) return true;
    return false;
}

static void on_enter(Trace *t, u32 step, const char *name) {
    /* glibc's internal spellings: __strcmp_sse2_unaligned, __libc_malloc ... */
    char s[64];
    while (*name == '_') name++;
    if (!strncmp(name, "libc_", 5)) name += 5;
    if (!strncmp(name, "GI_", 3)) { name += 3; while (*name == '_') name++; }
    snprintf(s, sizeof s, "%s", name);
    char *cut = strstr(s, "_sse");
    if (cut) *cut = 0;
    name = s;
    u64 a[4] = {reg_u64(t, RDI), reg_u64(t, RSI), reg_u64(t, RDX), reg_u64(t, RCX)};
    u64 sp = reg_u64(t, RSP);

    if (!alloc.active) {
        int k = 0;
        u64 size = a[0];
        if (!strcmp(name, "malloc")) k = A_MALLOC;
        else if (!strcmp(name, "calloc")) k = A_MALLOC, size = a[0] * a[1];
        else if (!strcmp(name, "aligned_alloc") || !strcmp(name, "memalign")) k = A_MALLOC, size = a[1];
        else if (!strcmp(name, "realloc")) k = A_REALLOC, size = a[1];
        else if (!strcmp(name, "free") || !strcmp(name, "cfree")) k = A_FREE;
        if (k) {
            alloc.kind = k, alloc.sp = sp, alloc.ptr = a[0], alloc.size = size;
            alloc.step = step, alloc.active = true, alloc.site = t->steps.data[step];
            alloc.zeroed = !strcmp(name, "calloc");
            if (k == A_FREE) heap_free(t, a[0], step);
            u64 full;
            u64 szloc = k == A_REALLOC ? GPR(RSI) : GPR(RDI);
            if (k != A_FREE && taint_count(t, szloc, 4) && overflowed_size(size, step, &full) &&
                first_time("int-overflow", t->steps.data[step]))
                report(t, step, HIGH, "integer-overflow", szloc, 8, NONE,
                       text("Allocation size overflowed: %s(%llu) where the real size is %llu", name,
                            (unsigned long long)size, (unsigned long long)full),
                       text("The size was computed from the input and wrapped around, so %llu bytes were "
                            "requested instead of %llu. A copy sized by the real value then overruns the "
                            "undersized buffer.", (unsigned long long)size, (unsigned long long)full));
            return;
        }
    }

    static const struct { const char *name; int arg; } fmts[] = {
        {"printf", 0}, {"vprintf", 0}, {"fprintf", 1}, {"vfprintf", 1}, {"dprintf", 1}, {"sprintf", 1},
        {"vsprintf", 1}, {"snprintf", 2}, {"vsnprintf", 2}, {"syslog", 1}, {"printf_chk", 1},
        {"fprintf_chk", 2}, {"vprintf_chk", 1}, {"vfprintf_chk", 2}, {"err", 1}, {"warn", 0}, {"scanf", 0}};
    for (size_t i = 0; i < sizeof fmts / sizeof *fmts; i++) {
        if (strcmp(name, fmts[i].name)) continue;
        u64 f = a[fmts[i].arg];
        size_t n = length_at(t, f, 1024);
        if (!taint_count(t, f, n) || !first_time("fmt", t->steps.data[step])) break;
        char *str = string_at(t, f, 60);
        bool active = strchr(str, '%') != NULL;
        report(t, step, active ? CRITICAL : HIGH, "format-string", f, (u16)n, NONE,
               text("Input used as the format string of %s", name),
               text("%s receives \"%s\" as its format. %%p prints values from the stack, %%s reads and %%n "
                    "writes through pointers found there.%s",
                    name, str, active ? "" : " This run's input contains no % yet."));
        free(str);
    }

    static const char *const shells[] = {"system", "popen", "execl", "execlp", "execv", "execvp", "execve", NULL};
    if (any_of(name, shells)) {
        size_t n = length_at(t, a[0], 1024);
        if (taint_count(t, a[0], n) && first_time("cmd", t->steps.data[step])) {
            char *str = string_at(t, a[0], 80);
            report(t, step, CRITICAL, "command-injection", a[0], (u16)n, NONE,
                   text("Input reaches %s()", name), text("The command is \"%s\".", str));
            free(str);
        }
    }

    static const char *const compares[] = {"strcmp", "strncmp", "memcmp", "bcmp", "strcasecmp",
                                           "strncasecmp", "memcmpeq", NULL};
    if (!strcmp_call.active && any_of(name, compares) && t->cmps.len < 20000) {
        bool counted = strchr(name, 'n') || name[0] == 'm' || name[0] == 'b';
        size_t max = counted && a[2] < 256 ? a[2] : 256;
        size_t n0 = length_at(t, a[0], max), n1 = length_at(t, a[1], max);
        if (name[0] == 'm' || name[0] == 'b') n0 = n1 = max;
        u32 la = taint_span(t, a[0], n0), lb = taint_span(t, a[1], n1);
        if (la || lb) {
            Cmp m = {.step = step, .a = a[0], .b = a[1], .fn = 1, .la = la, .lb = lb,
                     .size = (u8)(n0 > 255 ? 255 : n0), .sa = string_at(t, a[0], max > 48 ? 48 : max),
                     .sb = string_at(t, a[1], max > 48 ? 48 : max)};
            vec_push(&t->cmps, m);
            strcmp_call.cmp = (u32)t->cmps.len - 1, strcmp_call.sp = sp, strcmp_call.active = true;
        }
    }
}

/* ------------------------------------------------------------ every step -- */

static void operand_text(char *out, size_t cap, const Code *c) {
    char b[160];
    x86_format(&c->in, c->pc, b, sizeof b);
    snprintf(out, cap, "%s", b);
}

void detect_before(Trace *t, const Ctx *c) {
    phase = 0;
    const Insn *in = &c->code->in;
    u64 pc = c->code->pc;
    if (in_program(t, pc)) watch_arith(t, c);
    if (in->kind == K_RET) {
        u64 slot = reg_u64(t, RSP), target = model_u64(t, slot);
        while (stack.len && stack.data[stack.len - 1].slot < slot) {
            Frame *f = &stack.data[--stack.len];
            t->calls.data[f->call].end = c->step;
        }
        Frame *f = stack.len && stack.data[stack.len - 1].slot == slot ? &stack.data[stack.len - 1] : NULL;
        size_t dirty = taint_count(t, slot, 8);
        if (dirty && (!f || target != f->ret)) {
            hijacks++;
            if (hijacks == 1) {
                bool exact = verbatim(t, slot, 8);
                report(t, c->step, CRITICAL, "return-hijack", slot, 8, NONE,
                       text("%s returns to an address from the input", where(t, pc)),
                       text("ret jumps to %s. %s %s%s.", where(t, target),
                            dirty == 8 ? "All eight bytes come from" : "Part of the address comes from",
                            label_str(t, taint_span(t, slot, 8)), exact ? ", copied unchanged" : ""));
                hijack_finding = (u32)t->findings.len - 1;
            } else if (hijacks < 14) {
                buf_printf(&chain, "%s%s", hijacks > 2 ? ", " : "", where(t, target));
            }
        }
    }
    if (in->kind == K_CALL || in->kind == K_JMP) {
        const Ref *r = c->nref && c->ref[0].op == 0 && in->nops ? &c->ref[0] : NULL;
        if (r && r->size == 8) {
            u64 target = model_u64(t, r->addr);
            if (r->addr >= PAGE && elf_slot(r->addr)) sym_alias(target, elf_slot(r->addr));
            if (taint_count(t, r->addr, 8) >= 4 && first_time("icall", pc))
                report(t, c->step, CRITICAL, "call-hijack", r->addr, 8, NONE,
                       text("Indirect %s at %s goes where the input says", in->mn, where(t, pc)),
                       text("The target is %s, taken from %s.", where(t, target),
                            label_str(t, taint_span(t, r->addr, 8))));
        }
    }
    if ((in->kind == K_CMP || in->kind == K_CMPS) && c->nref && t->cmps.len < 20000 && in_program(t, pc)) {
        const Ref *a = NULL, *b = NULL;
        for (int i = 0; i < c->nref; i++) {
            if (c->ref[i].op == 0) a = &c->ref[i];
            if (c->ref[i].op == 1) b = &c->ref[i];
        }
        u32 la = a ? taint_span(t, a->addr, a->size) : 0, lb = b ? taint_span(t, b->addr, b->size) : 0;
        if ((la || lb) && in->op[0].size <= 8) {
            Cmp m = {.step = c->step, .size = (u8)in->op[0].size, .la = la, .lb = lb, .taken = 2};
            u64 mask = m.size == 8 ? ~0ULL : (1ULL << (8 * m.size)) - 1;
            m.a = (a ? model_u64(t, a->addr) : (u64)in->op[0].imm) & mask;
            m.b = (b ? model_u64(t, b->addr) : (u64)in->op[1].imm) & mask;
            vec_push(&t->cmps, m);
            last_cmp = (int)t->cmps.len - 1;
        }
    }

    if (alloc.active) return;
    bool own = in_program(t, pc);
    for (int i = 0; i < c->nref; i++) {
        const Ref *r = &c->ref[i];
        if (r->addr < PAGE) continue;
        bool wr = r->rw & WR;
        if (t->heap.len && (own || wr)) heap_access(t, c, r->addr, r->size, wr);
        if (wr && t->heap.len) init_write(t, r->addr, r->size);
        if (!wr || in->op[r->op].type != O_MEM) continue;
        const MemRef *m = &in->op[r->op].mem;
        if (m->base < 0 || m->base == RIP || m->base == RSP) continue;
        u64 base = GPR(m->base);
        u32 l = taint_get(t, base);
        if (!l) continue;
        if (verbatim(t, base, 6)) {
            if (!first_time("wild", pc)) continue;
            u32 lv = taint_span(t, in->nops > 1 && c->ref[0].op != 1 && c->nref > 1 ? c->ref[1].addr : base, 1);
            report(t, c->step, CRITICAL, "arbitrary-write", base, 8, NONE,
                   text("Input chooses the address written at %s", where(t, pc)),
                   text("The pointer in %s is %s, copied from %s.%s", loc_name((u16)base, 8), where(t, r->addr),
                        label_str(t, taint_span(t, base, 8)), lv ? " The value depends on the input too." : ""));
        } else if (own && taint_count(t, base, 8) >= 4 && first_time("index", pc)) {
            report(t, c->step, NOTE, "input-index", base, 8, NONE,
                   text("Input influences the address written at %s", where(t, pc)),
                   text("The address was computed from %s. That is normal for an array index, as long as it "
                        "was checked against the size of the array.", label_str(t, taint_span(t, base, 8))));
        }
    }
}

static void check_writes(Trace *t, const Ctx *c) {
    u64 sp = reg_u64(t, RSP);
    while (canaries.len && canaries.data[canaries.len - 1].addr < sp) canaries.len--;
    for (; seen_writes < t->writes.len; seen_writes++) {
        Write w = t->writes.data[seen_writes];
        if (w.addr < PAGE || !stack.len || w.addr + w.len <= sp) continue;
        for (size_t i = canaries.len; i--;) {
            Canary *k = &canaries.data[i];
            if (k->reported || k->step == w.step || w.addr >= k->addr + 8 || w.addr + w.len <= k->addr) continue;
            k->reported = true;
            report(t, w.step, HIGH, "canary-smashed", k->addr, 8, NONE,
                   text("Stack canary overwritten at %s", where(t, c->code->pc)),
                   text("The guard value at 0x%llx was stored at step %u and has now been changed by %s. The "
                        "function will abort when it returns, unless the overwrite puts the right value back.",
                        (unsigned long long)k->addr, k->step,
                        label_str(t, taint_span(t, k->addr, 8))));
        }
        if (c->code->in.kind == K_CALL) continue;
        for (size_t i = stack.len; i--;) {
            Frame *f = &stack.data[i];
            if (f->slot >= w.addr + w.len) break;
            if (f->reported || f->slot < sp || w.addr >= f->slot + 8) continue;
            u32 l = taint_span(t, f->slot, 8);
            if (!l && model_u64(t, f->slot) == f->ret) continue;
            f->reported = true;
            u32 name = t->calls.data[f->call].name;
            report(t, w.step, CRITICAL, "return-overwrite", f->slot, 8, NONE,
                   text("Return address of %s overwritten at %s", t->names.data[name], where(t, c->code->pc)),
                   text("The slot at 0x%llx held %s. The new bytes come from %s.", (unsigned long long)f->slot,
                        where(t, f->ret), label_str(t, l)));
        }
    }
}

void detect_after(Trace *t, const Ctx *c) {
    const Insn *in = &c->code->in;
    phase = 1;
    for (; fresh < t->findings.len; fresh++) {
        Finding *f = &t->findings.data[fresh];
        if (f->at > f->step) f->label = taint_span(t, f->loc, f->len);
    }
    check_writes(t, c);

    /* Following the canary: loaded from fs:0x28, then stored in the frame. */
    static u64 canary;
    if (in->kind == K_MOV && in->nops == 2) {
        const MemRef *m = &in->op[1].mem;
        if (in->op[1].type == O_MEM && m->seg == 1 && m->disp == 0x28 && m->base < 0)
            canary = reg_u64(t, in->op[0].loc / 8);
        else if (canary && in->op[0].type == O_MEM && in->op[0].size == 8 && c->nref &&
                 model_u64(t, c->ref[0].addr) == canary) {
            Canary k = {c->ref[0].addr, c->step, false};
            vec_push(&canaries, k);
        }
    }

    if (in->kind == K_JCC) last_cmp = -1;
    if (last_cmp >= 0) {
        Cmp *m = &t->cmps.data[last_cmp];
        m->taken = m->a == m->b;
        last_cmp = -1;
    }

    if (in->kind == K_CALL || in->kind == K_JMP) {
        const char *name = sym_exact(c->next);
        char b[300];                         /* outlives the block below: name may point here */
        if (in->kind == K_CALL) {
            if (!name) describe_addr(t, c->next, b, sizeof b), name = b;
            Call k = {.step = c->step, .end = NONE, .depth = (u32)stack.len, .name = name_id(t, name), .target = c->next};
            vec_push(&t->calls, k);
            Frame f = {reg_u64(t, RSP), c->code->pc + in->len, (u32)t->calls.len - 1, false};
            vec_push(&stack, f);
        } else if (name && stack.len) {
            Call *k = &t->calls.data[stack.data[stack.len - 1].call];
            if (strstr(t->names.data[k->name], "@plt")) k->name = name_id(t, name), k->target = c->next;
        }
        if (name && !strstr(name, "@plt")) on_enter(t, c->step, name);
    }
    if (in->kind == K_RET) {
        u64 slot = reg_u64(t, RSP) - 8;
        if (stack.len && stack.data[stack.len - 1].slot == slot) {
            Frame f = stack.data[--stack.len];
            Call *k = &t->calls.data[f.call];
            k->end = c->step;
            k->hijacked = c->next != f.ret;
        }
        if (alloc.active && slot == alloc.sp) {
            u64 p = reg_u64(t, RAX);
            alloc.active = false;
            if (alloc.kind == A_MALLOC && p) heap_new(t, p, alloc.size, alloc.zeroed, 0);
            if (alloc.kind == A_REALLOC) {
                u64 keep = 0;   /* realloc preserves the old contents, so treat them as defined */
                if (alloc.ptr)
                    for (size_t i = t->heap.len; i--;)
                        if (t->heap.data[i].ptr == alloc.ptr && t->heap.data[i].freed == NONE) {
                            keep = t->heap.data[i].size;
                            break;
                        }
                if (alloc.ptr && (p || !alloc.size)) heap_free(t, alloc.ptr, alloc.step);
                if (p) heap_new(t, p, alloc.size, 0, keep < alloc.size ? keep : alloc.size);
            }
        }
        if (strcmp_call.active && slot >= strcmp_call.sp) {
            t->cmps.data[strcmp_call.cmp].taken = (u32)reg_u64(t, RAX) == 0;
            strcmp_call.active = false;
        }
        /* A hijacked return can land on a function: ret2libc. */
        const char *name = hijacks ? sym_exact(c->next) : NULL;
        if (name) on_enter(t, c->step, name);
    }
}

/* -------------------------------------------------------------- syscalls -- */

static const char *const sysnames[] = {
    [0] = "read", "write", "open", "close", "stat", "fstat", "lstat", "poll", "lseek", "mmap", "mprotect",
    "munmap", "brk", "rt_sigaction", "rt_sigprocmask", "rt_sigreturn", "ioctl", "pread64", "pwrite64", "readv",
    "writev", "access", "pipe", "select", "sched_yield", "mremap", [32] = "dup", "dup2", "pause", "nanosleep",
    [37] = "alarm", [39] = "getpid", [41] = "socket", "connect", "accept", "sendto", "recvfrom", "sendmsg",
    "recvmsg", "shutdown", "bind", "listen", "getsockname", "getpeername", "socketpair", "setsockopt",
    "getsockopt", "clone", "fork", "vfork", "execve", "exit", "wait4", "kill", "uname", [72] = "fcntl",
    [78] = "getdents", "getcwd", "chdir", [82] = "rename", "mkdir", "rmdir", "creat", "link", "unlink",
    [89] = "readlink", [96] = "gettimeofday", [102] = "getuid", [104] = "getgid", [107] = "geteuid", "getegid",
    [131] = "sigaltstack", [157] = "prctl", "arch_prctl", [186] = "gettid", [200] = "tkill", "time", "futex",
    [217] = "getdents64", "set_tid_address", [228] = "clock_gettime", [230] = "clock_nanosleep", "exit_group",
    [234] = "tgkill", [257] = "openat", [262] = "newfstatat", [270] = "pselect6", "ppoll", [273] = "set_robust_list",
    [288] = "accept4", [292] = "dup3", "pipe2", [302] = "prlimit64", [317] = "seccomp", "getrandom",
    [322] = "execveat", [332] = "statx", [334] = "rseq", [435] = "clone3"};

static void leak_scan(Trace *t, u32 step, u64 buf, u64 len) {
    if (len > 1 << 16) len = 1 << 16;
    for (u64 i = 0; i < len; i++) {
        u64 v = 0;
        int n = 0;
        u8 first[2];
        model_read(t, buf + i, first, 2);
        if (first[0] == '0' && first[1] == 'x') { /* printed with %p */
            for (n = 2; n < 14 && i + (u64)n < len; n++) {
                u8 ch;
                model_read(t, buf + i + (u64)n, &ch, 1);
                if (!isxdigit(ch)) break;
                v = v * 16 + (u64)(isdigit(ch) ? ch - '0' : tolower(ch) - 'a' + 10);
            }
            if (n < 10) continue;
        } else if (i + 6 <= len) { /* raw bytes */
            v = model_u64(t, buf + i) & 0xffffffffffffULL;
            n = 6;
            if (v >> 40 != 0x7f && v >> 40 != 0x55 && v >> 40 != 0x56) continue;
        }
        const Region *r = v ? region_of(t, v) : NULL;
        if (!r) continue;
        const char *slash = strrchr(r->name, '/');
        const char *name = slash ? slash + 1 : r->name[0] ? r->name : "anonymous memory";
        if (!first_time("leak", (u64)(uintptr_t)t->names.data[name_id(t, name)])) continue;
        report(t, step, HIGH, "address-leak", buf + i, (u16)n, NONE,
               text("Output reveals an address in %s", name),
               text("The bytes at offset %llu of this write are 0x%llx (%s). That is enough to undo address "
                    "randomisation for %s.", (unsigned long long)i, (unsigned long long)v, where(t, v), name));
        i += (u64)n - 1;
    }
}

/* Output that sends never-written bytes of a live heap chunk: a memory
 * disclosure. The bytes still hold leftover heap data the program never set. */
static void disclosure_scan(Trace *t, u32 step, u64 buf, u64 len) {
    if (len > INIT_MAX) len = INIT_MAX;
    for (u64 i = 0; i < len;) {
        Chunkh *h = chunk_of(t, buf + i);
        u32 id = h ? (u32)(h - t->heap.data) : NONE;
        if (!h || h->freed != NONE || id >= inited.len || buf + i < h->ptr) { i++; continue; }
        Init *in = &inited.data[id];
        if (init_has(in, buf + i - h->ptr)) { i++; continue; }
        u64 run = 0, nz = 0;   /* a maximal uninitialised run inside this chunk */
        while (i + run < len) {
            u64 off = buf + i + run - h->ptr;
            if (off >= in->size || init_has(in, off)) break;
            u8 b;
            model_read(t, buf + i + run, &b, 1);
            nz += b != 0;
            run++;
        }
        u64 start = buf + i - h->ptr;
        if (run >= LEAK_MIN && nz && first_time("uninit", h->ptr + start))
            report(t, step, HIGH, "memory-disclosure", buf + i, (u16)(run > 65535 ? 65535 : run), h->step,
                   text("Output leaks %llu uninitialised bytes from a heap buffer", (unsigned long long)run),
                   text("This write sends bytes %llu-%llu of the %llu-byte chunk at 0x%llx, allocated at step "
                        "%u but never written there. They still hold leftover heap data, disclosing memory the "
                        "program never meant to reveal (a Heartbleed-style leak).",
                        (unsigned long long)start, (unsigned long long)(start + run - 1),
                        (unsigned long long)h->size, (unsigned long long)h->ptr, h->step));
        i += run ? run : 1;
    }
}

/* A range the kernel wrote on the program's behalf (e.g. read() into a buffer).
 * The instruction-level checks never see these, so check heap bounds here. */
void detect_memwrite(Trace *t, u32 step, u64 addr, u64 n) {
    if (!t->heap.len || !n) return;
    init_write(t, addr, n);   /* the kernel filled this range (e.g. read() into a buffer) */
    Chunkh *h = chunk_of(t, addr);
    if (!h) h = chunk_of(t, addr - 16);
    if (!h || h->freed != NONE) return;
    if (addr < h->ptr || addr + n <= h->ptr + h->size) return;   /* fits */
    if (!first_time("oob-syscall", (u32)(h - t->heap.data))) return;
    u64 pc = t->code.data[t->steps.data[step]].pc;
    report(t, step, CRITICAL, "heap-overflow", h->ptr + h->size, 8, h->step,
           text("Buffer overflow: %llu bytes read into a %llu-byte heap chunk at %s",
                (unsigned long long)n, (unsigned long long)h->size, where(t, pc)),
           text("The chunk at 0x%llx holds %llu bytes but %llu were written into it, past the end by "
                "%llu bytes. The length came from the input, so it is attacker-controlled.",
                (unsigned long long)h->ptr, (unsigned long long)h->size, (unsigned long long)n,
                (unsigned long long)(addr + n - (h->ptr + h->size))));
}

void detect_syscall(Trace *t, u32 step, u64 nr, const u64 arg[6], i64 ret) {
    char b[32];
    phase = 1;
    const char *name = nr < sizeof sysnames / sizeof *sysnames ? sysnames[nr] : NULL;
    if (!name) snprintf(b, sizeof b, "syscall_%llu", (unsigned long long)nr), name = b;
    Sys s = {.step = step, .name = name_id(t, name), .ret = ret};
    memcpy(s.arg, arg, sizeof s.arg);
    vec_push(&t->syscalls, s);
    if ((nr == 1 && (arg[0] == 1 || arg[0] == 2 || arg[0] > 2)) || nr == 44) {
        leak_scan(t, step, arg[1], arg[2]);
        disclosure_scan(t, step, arg[1], arg[2]);
    }
    if (nr == 59) {
        char *path = string_at(t, arg[0], 80);
        bool bad = hijacks || taint_count(t, arg[0], strlen(path));
        report(t, step, bad ? CRITICAL : NOTE, "exec", GPR(RDI), 8, NONE, text("execve(\"%s\")", path),
               text("%s", bad ? "The program starts another one after the input took control of it."
                              : "The program replaces itself with another one."));
        free(path);
    }
}

/* ------------------------------------------------------------------- end -- */

static int by_severity(const void *a, const void *b) {
    const Finding *x = a, *y = b;
    if (x->severity != y->severity) return y->severity - x->severity;
    return x->step < y->step ? -1 : x->step > y->step;
}

void detect_end(Trace *t) {
    phase = 0;
    if (hijacks > 1) {
        Finding *f = &t->findings.data[hijack_finding];
        buf_put(&chain, "", 1);
        f->detail = text("%s %u more returns follow, a return-oriented chain: %s.", f->detail, hijacks - 1,
                         (char *)chain.data);
    }
    u32 last = t->steps.len ? (u32)t->steps.len - 1 : 0;
    if (t->signal && t->steps.len) {
        const Code *c = &t->code.data[t->steps.data[last]];
        char ins[200];
        operand_text(ins, sizeof ins, c);
        const char *sig = sigabbrev_np(t->signal);
        bool gone = !c->mapped;
        u64 loc = GPR(RSP);
        const char *why = "";
        if (gone && last) {
            /* Lineage of the pc: the slot the last ret took it from. */
            loc = reg_u64(t, RSP) - 8;
            why = "There is no code at that address.";
        } else if (t->signal == SIGABRT) {
            why = "The program stopped itself, usually after a failed check. Its last output says which.";
        } else {
            for (int i = 0; i < c->in.nall; i++) {
                const Opnd *o = &c->in.op[i];
                if (o->type != O_MEM) continue;
                if (o->mem.base >= 0 && o->mem.base < RIP) loc = GPR(o->mem.base);
                if (o->mem.index >= 0 && !taint_count(t, loc, 8)) loc = GPR(o->mem.index);
            }
        }
        u32 l = taint_span(t, loc, 8);
        report(t, last, l ? CRITICAL : HIGH, "crash", loc, 8, NONE,
               text("SIG%s at %s", sig ? sig : "?", where(t, c->pc)),
               gone ? text("%s%s%s", why, l ? " It came from " : "", l ? label_str(t, l) : "")
                    : text("Instruction: %s. %s%s%s%s", ins, why, l ? "The address in " : "",
                           l ? loc_name((u16)loc, 8) : "",
                           l ? text(" depends on %s.", label_str(t, l)) : ""));
    }
    for (size_t i = 0; i < t->calls.len; i++)
        if (t->calls.data[i].end == NONE) t->calls.data[i].end = last;
    if (t->findings.len)
        qsort(t->findings.data, t->findings.len, sizeof *t->findings.data, by_severity);
}
