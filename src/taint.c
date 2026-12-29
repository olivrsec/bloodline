/* Shadow memory. Every byte of every register and every touched page carries a
 * label, the set of input bytes it was computed from. */
#include "trace.h"

#define MAX_RANGES 16

static Map memo;       /* (a, b) -> union */
static Map by_hash;    /* range list -> label */

u8 *pages_get(const Pages *p, u64 addr) {
    u32 *i = map_get(&p->idx, addr / PAGE);
    return i ? p->pages.data[*i] : NULL;
}
u8 *pages_make(Pages *p, u64 addr) {
    u8 *q = pages_get(p, addr);
    if (q) return q;
    q = xcalloc(PAGE, p->unit);
    map_put(&p->idx, addr / PAGE, (u32)p->pages.len);
    vec_push(&p->pages, q);
    return q;
}

/* ---------------------------------------------------------------- labels -- */

static u32 intern(Trace *t, const Range *r, u32 n) {
    u64 h = 0xcbf29ce484222325ULL;
    for (u32 i = 0; i < n; i++) h = (h ^ r[i].lo) * 0x100000001b3ULL, h = (h ^ r[i].hi) * 0x100000001b3ULL;
    for (u32 *hit; (hit = map_get(&by_hash, h)); h++) {
        const Label *l = &t->labels.data[*hit];
        if (l->n == n && !memcmp(&t->ranges.data[l->off], r, n * sizeof *r)) return *hit;
    }
    Label l = {(u32)t->ranges.len, (u16)n};
    for (u32 i = 0; i < n; i++) vec_push(&t->ranges, r[i]);
    vec_push(&t->labels, l);
    map_put(&by_hash, h, (u32)t->labels.len - 1);
    return (u32)t->labels.len - 1;
}

u32 label_union(Trace *t, u32 a, u32 b) {
    if (a == b || !b) return a;
    if (!a) return b;
    if (a > b) { u32 s = a; a = b, b = s; }
    u64 key = (u64)a << 32 | b;
    u32 *hit = map_get(&memo, key);
    if (hit) return *hit;

    Range r[2 * MAX_RANGES];
    u32 n = 0;
    const Label *la = &t->labels.data[a], *lb = &t->labels.data[b];
    const Range *p = &t->ranges.data[la->off], *pe = p + la->n;
    const Range *q = &t->ranges.data[lb->off], *qe = q + lb->n;
    while (p < pe || q < qe) {
        const Range *x = q == qe || (p < pe && p->lo <= q->lo) ? p++ : q++;
        if (n && x->lo <= r[n - 1].hi) {
            if (x->hi > r[n - 1].hi) r[n - 1].hi = x->hi;
        } else {
            r[n++] = *x;
        }
    }
    while (n > MAX_RANGES) { /* close the smallest gap */
        u32 best = 0;
        for (u32 i = 1; i + 1 < n; i++)
            if (r[i + 1].lo - r[i].hi < r[best + 1].lo - r[best].hi) best = i;
        r[best].hi = r[best + 1].hi;
        memmove(&r[best + 1], &r[best + 2], (n - best - 2) * sizeof *r);
        n--;
    }
    u32 res = intern(t, r, n);
    map_put(&memo, key, res);
    return res;
}

void label_text(const Trace *t, u32 label, Buf *out) {
    const Label *l = &t->labels.data[label];
    if (!l->n) buf_str(out, "nothing");
    int shown = 0;
    for (u32 i = 0; i < l->n; i++) {
        Range r = t->ranges.data[l->off + i];
        /* A range can cross chunks, and chunks that follow each other in one
         * source are one span to the reader. */
        for (size_t c = 0; c < t->chunks.len && r.lo < r.hi; c++) {
            const Chunk *k = &t->chunks.data[c];
            if (r.lo < k->base || r.lo >= k->base + k->len) continue;
            u32 lo = r.lo - k->base + k->srcoff, end = lo;
            for (; c < t->chunks.len && r.lo < r.hi; c++) {
                const Chunk *m = &t->chunks.data[c];
                if (m->src != k->src || r.lo < m->base || r.lo >= m->base + m->len) break;
                u32 stop = r.hi < m->base + m->len ? r.hi : m->base + m->len;
                end = stop - m->base + m->srcoff;
                r.lo = stop;
            }
            c--;
            if (++shown > 4) { buf_str(out, ", ..."); return; }
            buf_printf(out, "%s%s[%u", shown > 1 ? ", " : "", t->sources.data[k->src].name, lo);
            if (end - lo > 1) buf_printf(out, "..%u", end - 1);
            buf_str(out, "]");
        }
    }
    buf_put(out, "", 1);
    out->len--;
}

/* ---------------------------------------------------------------- shadow -- */

u32 taint_get(const Trace *t, u64 addr) {
    const u32 *p = (const u32 *)(const void *)pages_get(&t->shadow, addr);
    return p ? p[addr % PAGE] : 0;
}

u32 taint_span(Trace *t, u64 addr, size_t n) {
    u32 l = 0;
    for (size_t i = 0; i < n; i++) l = label_union(t, l, taint_get(t, addr + i));
    return l;
}

size_t taint_count(const Trace *t, u64 addr, size_t n) {
    size_t c = 0;
    for (size_t i = 0; i < n; i++) c += taint_get(t, addr + i) != 0;
    return c;
}

/* Store labels and log what changed, run-length encoded. */
static void store(Trace *t, u32 step, u64 addr, const u32 *l, size_t n) {
    TaintRun run = {0};
    for (size_t i = 0; i < n; i++) {
        u64 a = addr + i;
        u32 *p = (u32 *)(void *)pages_get(&t->shadow, a);
        if (!p) {
            if (!l[i]) continue;
            p = (u32 *)(void *)pages_make(&t->shadow, a);
        }
        if (p[a % PAGE] == l[i]) continue;
        p[a % PAGE] = l[i];
        if (run.len && run.label == l[i] && run.addr + run.len == a) {
            run.len++;
        } else {
            if (run.len) vec_push(&t->taints, run);
            run = (TaintRun){.addr = a, .step = step, .len = 1, .label = l[i]};
        }
    }
    if (run.len) vec_push(&t->taints, run);
}

void taint_clear(Trace *t, u32 step, u64 addr, size_t n) {
    static const u32 zero[256];
    for (size_t i = 0; i < n; i += 256) store(t, step, addr + i, zero, n - i < 256 ? n - i : 256);
}

void taint_source(Trace *t, u32 step, u32 src, u32 srcoff, u64 addr, const u8 *p, size_t n) {
    if (!n) return;
    Chunk c = {addr, src, srcoff, (u32)t->input.len, (u32)n, step};
    vec_push(&t->chunks, c);
    buf_put(&t->input, p, n);
    for (size_t i = 0; i < n; i++) {
        Range r = {c.base + (u32)i, c.base + (u32)i + 1};
        u32 l = intern(t, &r, 1);
        store(t, step, addr + i, &l, 1);
    }
    for (size_t i = 0; i < n; i += 0x8000) {
        Flow f = {.dst = addr + i, .step = step, .kind = F_SOURCE,
                  .len = (u16)(n - i < 0x8000 ? n - i : 0x8000)};
        vec_push(&t->flows, f);
    }
}

void taint_init(Trace *t) {
    t->mem.unit = 1;
    t->shadow.unit = sizeof(u32);
    pages_make(&t->mem, 0);
    pages_make(&t->shadow, 0);
    vec_push(&t->labels, ((Label){0, 0}));
}

/* ----------------------------------------------------------- propagation -- */

typedef struct { u32 l[32]; } Lab;

static Lab load(const Trace *t, const Ref *r) {
    Lab v = {{0}};
    for (int i = 0; i < r->size && i < 32; i++) v.l[i] = taint_get(t, r->addr + (u64)i);
    return v;
}

static u32 all(Trace *t, const Ref *r) { return taint_span(t, r->addr, r->size); }

static void flow(Trace *t, const Ctx *c, const Ref *dst, int kind, const Ref *const *src, int n) {
    Flow f = {.dst = dst->addr, .step = c->step, .len = dst->size, .kind = (u8)kind};
    for (int i = 0; i < n && f.nsrc < 3; i++)
        if (taint_count(t, src[i]->addr, src[i]->size))
            f.src[f.nsrc++] = (Span){src[i]->addr, src[i]->size};
    if (f.nsrc) vec_push(&t->flows, f);
}

/* Write labels to an operand. A 32-bit register write clears the upper half, a
 * VEX write to a vector register clears everything above it. */
static void put(Trace *t, const Ctx *c, const Ref *d, const u32 *l) {
    store(t, c->step, d->addr, l, d->size > 32 ? 32 : d->size);
    if (d->addr < LOC_FLAGS && d->size == 4) taint_clear(t, c->step, d->addr + 4, 4);
    if (c->code->in.vex && d->addr >= LOC_VEC && d->addr < LOC_END) {
        u64 end = (d->addr & ~31ULL) + 32;
        if (d->addr + d->size < end) taint_clear(t, c->step, d->addr + d->size, end - d->addr - d->size);
    }
}

void taint_step(Trace *t, const Ctx *c) {
    const Insn *in = &c->code->in;
    const Ref *op[8] = {0}, *rd[8], *wr[8];
    int nr = 0, nw = 0;
    bool any = false;
    for (int i = 0; i < c->nref; i++) {
        const Ref *r = &c->ref[i];
        op[r->op] = r;
        if (r->rw & RD) {
            rd[nr++] = r;
            any = any || taint_count(t, r->addr, r->size > 64 ? 64 : r->size);
        }
        if (r->rw & WR) wr[nw++] = r;
    }
    if (in->flags & FL_R) any = any || taint_get(t, LOC_FLAGS);

    Ref flags = {LOC_FLAGS, 1, RW, 0};
    if (!any) { /* the common case: everything written becomes clean */
        for (int i = 0; i < nw; i++) {
            taint_clear(t, c->step, wr[i]->addr, wr[i]->size);
            u32 zero[32] = {0};
            if (wr[i]->size <= 32) put(t, c, wr[i], zero);
        }
        if (in->flags & FL_W) taint_clear(t, c->step, LOC_FLAGS, 1);
        return;
    }

    Lab out = {{0}};
    const Ref *a = op[0], *b = op[1];
    const Ref *two[2] = {a, b};
    u32 fl = 0;

    switch (in->kind) {
    case K_NONE: case K_ZERO:
        for (int i = 0; i < nw; i++) taint_clear(t, c->step, wr[i]->addr, wr[i]->size);
        if (in->flags & FL_W) taint_clear(t, c->step, LOC_FLAGS, 1);
        return;

    case K_MOV: case K_MOVLOW: case K_MOVHI: case K_MOVS: case K_STOS: case K_LODS: {
        if (!a) return; /* rep with a zero count */
        if (b) {
            out = load(t, b);
            flow(t, c, a, F_COPY, &b, 1);
        }
        put(t, c, a, out.l);
        return;
    }
    case K_MOVSX: case K_CWIDE: {
        out = load(t, b);
        for (int i = b->size; i < a->size; i++) out.l[i] = out.l[b->size - 1];
        flow(t, c, a, F_COPY, &b, 1);
        put(t, c, a, out.l);
        return;
    }
    case K_CWD: {
        u32 top = taint_get(t, b->addr + b->size - 1);
        for (int i = 0; i < a->size; i++) out.l[i] = top;
        flow(t, c, a, F_MIX, &b, 1);
        put(t, c, a, out.l);
        return;
    }
    case K_LEA: {
        /* The address registers were appended as plain reads, see resolve(). */
        u32 acc = 0;
        for (int i = 0; i < a->size; i++) {
            for (int k = 0; k < nr; k++) acc = label_union(t, acc, taint_get(t, rd[k]->addr + (u64)i));
            out.l[i] = acc;
        }
        flow(t, c, a, F_MIX, rd, nr);
        put(t, c, a, out.l);
        return;
    }
    case K_LOGIC: case K_AND: case K_PLANE: case K_ADD: case K_MUL: {
        /* Which bytes of the inputs reach byte i of the output. */
        const Ref *s[4];
        int n = 0;
        for (int i = 0; i < nr && n < 4; i++) s[n++] = rd[i];
        u32 carry = in->flags & FL_R ? taint_get(t, LOC_FLAGS) : 0;
        int lane = in->kind == K_PLANE ? (in->elem ? in->elem : 4) : 1;
        u8 val[2][32] = {{0}};
        u8 imm[32] = {0};
        bool have_imm = false;
        if (in->kind == K_AND)
            for (int i = 0; i < in->nops; i++)
                if (in->op[i].type == O_IMM) {
                    have_imm = true;
                    for (int k = 0; k < 8; k++) imm[k] = (u8)((u64)in->op[i].imm >> (8 * k));
                }
        if (in->kind == K_AND)
            for (int k = 0; k < n && k < 2; k++)
                model_read(t, s[k]->addr, val[k], s[k]->size > 32 ? 32 : s[k]->size);
        for (int i = 0; i < a->size && i < 32; i++) {
            u32 l = in->kind == K_ADD || in->kind == K_MUL ? carry : 0;
            int from = i / lane * lane;
            for (int k = 0; k < n; k++)
                for (int j = from; j < from + lane && j < s[k]->size; j++)
                    l = label_union(t, l, taint_get(t, s[k]->addr + (u64)j));
            if (in->kind == K_AND) { /* x & 0 is 0 whatever x is */
                if (have_imm && !imm[i]) l = 0;
                if (n == 2) {
                    u32 l0 = taint_get(t, s[0]->addr + (u64)i), l1 = taint_get(t, s[1]->addr + (u64)i);
                    if ((!l0 && !val[0][i]) || (!l1 && !val[1][i])) l = 0;
                }
            }
            if (in->kind == K_ADD || in->kind == K_MUL) carry = l;
            out.l[i] = l;
            fl = label_union(t, fl, l);
        }
        flow(t, c, a, F_MIX, s, n);
        put(t, c, a, out.l);
        break;
    }
    case K_SHL: case K_SHR: case K_ROT: {
        const Ref *cnt = b && b->rw ? b : NULL;
        u32 lc = cnt ? taint_get(t, cnt->addr) : 0;
        unsigned n = cnt ? (u8)model_u64(t, cnt->addr) : (unsigned)in->op[1].imm;
        n &= a->size == 8 ? 63 : 31;
        Lab v = load(t, a);
        int bytes = (int)(n / 8), bits = (int)(n % 8), sz = a->size;
        for (int i = 0; i < sz; i++) {
            u32 l = lc;
            int from = in->kind == K_SHR ? i + bytes : i - bytes;
            int next = in->kind == K_SHR ? from + 1 : from - 1;
            if (in->kind == K_ROT) {
                if (in->mn[2] == 'r') from = i + bytes, next = from + 1; /* ror */
                from = ((from % sz) + sz) % sz, next = ((next % sz) + sz) % sz;
            }
            if (from >= 0 && from < sz) l = label_union(t, l, v.l[from]);
            if (bits && next >= 0 && next < sz) l = label_union(t, l, v.l[next]);
            if (in->kind == K_SHR && in->mn[1] == 'a' && from >= sz) l = label_union(t, l, v.l[sz - 1]);
            out.l[i] = l;
            fl = label_union(t, fl, l);
        }
        flow(t, c, a, F_MIX, two, cnt ? 2 : 1);
        put(t, c, a, out.l);
        break;
    }
    case K_CMP: case K_TEST: case K_CMPS: case K_SCAS:
        for (int i = 0; i < nr; i++)
            if (rd[i]->op < in->nops) fl = label_union(t, fl, all(t, rd[i]));
        if (nr) flow(t, c, &flags, F_MIX, rd, nr);
        break;
    case K_PUSH: case K_CALL: {
        const Ref *dst = NULL, *src = in->nops && a && (a->rw & RD) ? a : NULL;
        for (int i = 0; i < nw; i++) if (wr[i]->addr >= PAGE) dst = wr[i];
        if (!dst) return;
        if (in->kind == K_PUSH && src) out = load(t, src), flow(t, c, dst, F_COPY, &src, 1);
        put(t, c, dst, out.l);
        return;
    }
    case K_POP: case K_LEAVE: {
        const Ref *src = NULL, *dst = in->kind == K_POP ? a : NULL;
        for (int i = 0; i < nr; i++) if (rd[i]->addr >= PAGE) src = rd[i];
        if (in->kind == K_LEAVE) {
            const Ref *sp = op[0], *bp = op[1];
            Lab v = load(t, bp);
            flow(t, c, sp, F_COPY, &bp, 1);
            put(t, c, sp, v.l);
            dst = bp;
        }
        if (!dst || !src) return;
        out = load(t, src);
        flow(t, c, dst, F_COPY, &src, 1);
        put(t, c, dst, out.l);
        return;
    }
    case K_RET: case K_JMP: case K_JCC: case K_SYSCALL:
        return;
    case K_SETCC:
        out.l[0] = taint_get(t, LOC_FLAGS);
        { const Ref *f = &flags; flow(t, c, a, F_MIX, &f, 1); }
        put(t, c, a, out.l);
        return;
    case K_CMOV: { /* data flow of the value that ends up there */
        u8 before[8], src[8], after[8] = {0};
        model_read(t, a->addr, before, 8);
        model_read(t, b->addr, src, b->size);
        memcpy(after, src, b->size);
        u32 eflags = (u32)model_u64(t, LOC_FLAGS);
        bool cf = eflags & 1, pf = eflags >> 2 & 1, zf = eflags >> 6 & 1, sf = eflags >> 7 & 1, of = eflags >> 11 & 1;
        bool v[8] = {of, cf, zf, cf || zf, sf, pf, sf != of, zf || sf != of};
        bool taken = v[in->cc >> 1] != (in->cc & 1);
        const Ref *from = taken ? b : a;
        out = load(t, from);
        if (taken) flow(t, c, a, F_COPY, &b, 1);
        put(t, c, a, out.l);
        return;
    }
    case K_XCHG: case K_XADD: {
        Lab va = load(t, a), vb = load(t, b);
        if (in->kind == K_XCHG) flow(t, c, a, F_COPY, &b, 1);
        else flow(t, c, a, F_MIX, two, 2);
        flow(t, c, b, F_COPY, &a, 1);
        if (in->kind == K_XADD) {
            u32 l = 0;
            for (int i = 0; i < a->size; i++) l = label_union(t, l, label_union(t, va.l[i], vb.l[i])), vb.l[i] = l;
            fl = l;
        }
        put(t, c, b, va.l);
        put(t, c, a, vb.l);
        break;
    }
    case K_CMPXCHG: {
        u8 x[8] = {0}, y[8] = {0};
        const Ref *acc = op[2];
        model_read(t, a->addr, x, a->size);
        model_read(t, acc->addr, y, a->size);
        fl = label_union(t, all(t, a), all(t, acc));
        const Ref *dst = memcmp(x, y, a->size) ? acc : a, *src = dst == a ? b : a;
        out = load(t, src);
        flow(t, c, dst, F_COPY, &src, 1);
        put(t, c, dst, out.l);
        break;
    }
    case K_BSWAP: {
        const Ref *s = b ? b : a;
        Lab v = load(t, s);
        for (int i = 0; i < a->size; i++) out.l[i] = v.l[a->size - 1 - i];
        flow(t, c, a, F_REV, &s, 1);
        put(t, c, a, out.l);
        return;
    }
    case K_UNPCKL: case K_UNPCKH: case K_PSHUFD: case K_PSLLDQ: case K_PSRLDQ:
    case K_PALIGNR: case K_BCAST: {
        const Ref *hi = rd[nr - 1], *lo = rd[0];
        Lab x = load(t, lo), y = load(t, hi);
        int e = in->elem ? in->elem : 8, n = a->size > 32 ? 32 : a->size;
        int k = (int)(u8)in->op[in->nops - 1].imm;
        for (int i = 0; i < n; i++) {
            int base = i & ~15, j = i & 15;
            if (in->kind == K_UNPCKL || in->kind == K_UNPCKH) {
                int cell = j / e, pos = cell / 2 * e + j % e + (in->kind == K_UNPCKH ? 8 : 0);
                out.l[i] = (cell & 1 ? y : x).l[base + pos];
            } else if (in->kind == K_PSHUFD) {
                out.l[i] = y.l[base + (k >> (j / 4 * 2) & 3) * 4 + j % 4];
            } else if (in->kind == K_PSLLDQ) {
                out.l[i] = j >= k ? x.l[base + j - k] : 0;
            } else if (in->kind == K_PSRLDQ) {
                out.l[i] = j + k < 16 ? x.l[base + j + k] : 0;
            } else if (in->kind == K_PALIGNR) {
                int s = j + k;
                out.l[i] = s < 16 ? y.l[base + s] : s < 32 ? x.l[base + s - 16] : 0;
            } else {
                out.l[i] = y.l[i % (hi->size ? hi->size : 1) % 32];
            }
        }
        flow(t, c, a, F_MIX, rd, nr);
        put(t, c, a, out.l);
        return;
    }
    case K_MOVMSK: {
        Lab v = load(t, b);
        int per = in->elem == 1 ? 8 : b->size;
        for (int i = 0; i < b->size && i < 32; i++) out.l[i / per] = label_union(t, out.l[i / per], v.l[i]);
        flow(t, c, a, F_MIX, &b, 1);
        put(t, c, a, out.l);
        return;
    }
    default: { /* K_MIX, K_FPU */
        u32 l = in->flags & FL_R ? taint_get(t, LOC_FLAGS) : 0;
        for (int i = 0; i < nr; i++) l = label_union(t, l, all(t, rd[i]));
        for (int i = 0; i < 32; i++) out.l[i] = l;
        for (int i = 0; i < nw; i++) {
            flow(t, c, wr[i], F_MIX, rd, nr);
            put(t, c, wr[i], out.l);
        }
        fl = l;
    }
    }
    if (in->flags & FL_W) {
        if (in->kind != K_CMP && in->kind != K_TEST && in->kind != K_CMPS && in->kind != K_SCAS)
            flow(t, c, &flags, F_MIX, rd, nr);
        store(t, c->step, LOC_FLAGS, &fl, 1);
    }
}
