/* Everything the user reads: lineage, the terminal report, JSON and HTML. */
#include "trace.h"
#include <ctype.h>
#include <errno.h>

/* --------------------------------------------------------------- lineage -- */

/* Label of a byte in the state at `at`, from the log. */
static u32 label_at(const Trace *t, u64 addr, u32 at) {
    size_t lo = 0, hi = t->taints.len;
    while (lo < hi) { /* first run at or after `at` */
        size_t mid = (lo + hi) / 2;
        if (t->taints.data[mid].step < at) lo = mid + 1;
        else hi = mid;
    }
    for (size_t i = lo; i--;) {
        const TaintRun *r = &t->taints.data[i];
        if (addr >= r->addr && addr < r->addr + r->len) return r->label;
    }
    return 0;
}

typedef struct { u32 step; u64 addr; } Hop;

/* Hops from the byte back to its source. Returns the input index, or NONE. */
static u32 trace_back(const Trace *t, u32 at, u64 addr, Hop *hop, int max, int *n) {
    *n = 0;
    for (size_t i = t->flows.len; i--;) {
        const Flow *f = &t->flows.data[i];
        if (f->step >= at || addr < f->dst || addr >= f->dst + f->len) continue;
        if (*n < max) hop[(*n)++] = (Hop){f->step, addr};
        at = f->step;
        u64 k = addr - f->dst;
        if (f->kind == F_SOURCE) {
            for (size_t c = t->chunks.len; c--;) {
                const Chunk *u = &t->chunks.data[c];
                if (u->step == f->step && addr >= u->addr && addr < u->addr + u->len)
                    return u->base + (u32)(addr - u->addr);
            }
            return NONE;
        }
        const Span *s = &f->src[0];
        if (f->kind == F_COPY) {
            addr = s->addr + (k < s->len ? k : s->len - 1u);
        } else if (f->kind == F_REV) {
            addr = s->addr + (f->len - 1u - k);
        } else { /* the same lane first, then any tainted byte */
            u64 next = 0;
            bool ok = false;
            for (int j = 0; j < f->nsrc && !ok; j++)
                if (k < f->src[j].len && label_at(t, f->src[j].addr + k, at)) next = f->src[j].addr + k, ok = true;
            for (int j = 0; j < f->nsrc && !ok; j++)
                for (u64 b = 0; b < f->src[j].len && !ok; b++)
                    if (label_at(t, f->src[j].addr + b, at)) next = f->src[j].addr + b, ok = true;
            if (!ok) return NONE;
            addr = next;
        }
        if (!at) return NONE;
    }
    return NONE;
}

static void place(const Trace *t, u64 a, char *out, size_t cap) {
    if (a < PAGE) snprintf(out, cap, "%s", loc_name((u16)(a < LOC_FLAGS ? a & ~7ULL : a), 8));
    else describe_addr(t, a, out, cap);
}

void lineage_print(const Trace *t, u32 at, u64 addr, FILE *f, const char *ind) {
    Hop hop[256];
    int n;
    u32 src = trace_back(t, at, addr, hop, 256, &n);
    char b[300], ins[160];
    if (src != NONE && src < t->input.len)
        for (size_t c = 0; c < t->chunks.len; c++) {
            const Chunk *u = &t->chunks.data[c];
            if (src < u->base || src >= u->base + u->len) continue;
            u8 v = t->input.data[src];
            fprintf(f, "%s%s[%u] = 0x%02x", ind, t->sources.data[u->src].name, src - u->base + u->srcoff, v);
            if (isprint(v)) fprintf(f, " '%c'", v);
            fputc('\n', f);
        }
    for (int i = n; i--;) {
        if (n > 10 && i == n - 6) { fprintf(f, "%s  ... %d more moves\n", ind, n - 9); i = 4; continue; }
        const Code *c = &t->code.data[t->steps.data[hop[i].step]];
        x86_format(&c->in, c->pc, ins, sizeof ins);
        place(t, hop[i].addr, b, sizeof b);
        fprintf(f, "%s  step %-8u -> %-28s %s\n", ind, hop[i].step, b, ins);
    }
}

/* -------------------------------------------------------------- terminal -- */

static const char *ended(const Trace *t, char *b, size_t cap) {
    if (t->ended) snprintf(b, cap, "%s", t->ended);
    else if (t->truncated) snprintf(b, cap, "still running when the step limit was reached");
    else if (t->signal) snprintf(b, cap, "killed by SIG%s", sigabbrev_np(t->signal) ? sigabbrev_np(t->signal) : "?");
    else snprintf(b, cap, "exited with code %d", t->exit_code);
    return b;
}

void report_text(const Trace *t, FILE *f, bool color) {
    const char *red = color ? "\033[1;31m" : "", *yel = color ? "\033[33m" : "", *dim = color ? "\033[2m" : "";
    const char *bold = color ? "\033[1m" : "", *off = color ? "\033[0m" : "";
    char b[256];
    fprintf(f, "\n%sbloodline%s  %s\n", red, off, t->cmdline);
    fprintf(f, "  %zu instructions in %.1f s, %zu input bytes, %s\n", t->steps.len, t->seconds, t->input.len,
            ended(t, b, sizeof b));
    if (t->checked_bytes)
        fprintf(f, "  %sself-check: %llu of %llu bytes of memory match the real process%s\n", dim,
                (unsigned long long)(t->checked_bytes - t->wrong_bytes), (unsigned long long)t->checked_bytes, off);
    if (t->wrong_regs) fprintf(f, "  %swarning: %llu register changes were not predicted%s\n", yel, (unsigned long long)t->wrong_regs, off);
    if (t->unknown_insns)
        fprintf(f, "  %swarning: %llu instructions are not in the decoder, their data flow is a guess%s\n", yel,
                (unsigned long long)t->unknown_insns, off);
    if (t->threads) fprintf(f, "  %swarning: the program started threads or children, only the first thread is recorded%s\n", yel, off);
    if (!t->findings.len) fprintf(f, "\n  No findings.\n");
    for (size_t i = 0; i < t->findings.len; i++) {
        const Finding *x = &t->findings.data[i];
        static const char *const sev[] = {"", "note", "high", "critical"};
        const char *c = x->severity == 3 ? red : x->severity == 2 ? yel : dim;
        fprintf(f, "\n  %s%-8s%s %s%s%s  %s[%s, step %u]%s\n", c, sev[x->severity], off, bold, x->title, off, dim,
                x->kind, x->step, off);
        /* wrap the detail at 88 columns */
        const char *p = x->detail;
        while (*p) {
            size_t n = strlen(p);
            if (n > 88) { n = 88; while (n && p[n] != ' ') n--; if (!n) n = 88; }
            fprintf(f, "           %.*s\n", (int)n, p);
            p += n;
            while (*p == ' ') p++;
        }
        if (x->label && x->severity > 1)
            for (u32 k = 0; k < x->len; k++)
                if (label_at(t, x->loc + k, x->at)) {
                    fputs(dim, f);
                    lineage_print(t, x->at, x->loc + k, f, "           ");
                    fputs(off, f);
                    break;
                }
    }
}

/* ------------------------------------------------------------------ json -- */

static void js(Buf *b, const char *s) { buf_json(b, s ? s : "", s ? strlen(s) : 0); }
#define SEP(i) ((i) ? "," : "")
#define H(x) ((unsigned long long)(x))

void report_json(const Trace *t, Buf *b) {
    char e[256];
    buf_str(b, "{\"program\":"), js(b, t->program);
    buf_str(b, ",\"cmdline\":"), js(b, t->cmdline);
    buf_str(b, ",\"ended\":"), js(b, ended(t, e, sizeof e));
    buf_printf(b, ",\"signal\":%d,\"exitCode\":%d,\"steps\":%zu,\"inputBytes\":%zu,\"truncated\":%s", t->signal,
               t->exit_code, t->steps.len, t->input.len, t->truncated ? "true" : "false");
    buf_printf(b, ",\"check\":{\"bytes\":%llu,\"wrong\":%llu,\"registers\":%llu,\"unknown\":%llu}", H(t->checked_bytes),
               H(t->wrong_bytes), H(t->wrong_regs), H(t->unknown_insns));
    buf_str(b, ",\"findings\":[");
    static const char *const sev[] = {"", "note", "high", "critical"};
    for (size_t i = 0; i < t->findings.len; i++) {
        const Finding *f = &t->findings.data[i];
        Buf l = {0};
        if (f->label) label_text(t, f->label, &l);
        buf_printf(b, "%s{\"kind\":\"%s\",\"severity\":\"%s\",\"step\":%u,\"at\":%u,\"loc\":%llu,\"len\":%u,\"label\":%u,\"cause\":%lld",
                   SEP(i), f->kind, sev[f->severity], f->step, f->at, H(f->loc), f->len, f->label,
                   f->cause == NONE ? -1LL : (long long)f->cause);
        buf_str(b, ",\"input\":"), buf_json(b, (char *)l.data, l.len);
        buf_str(b, ",\"title\":"), js(b, f->title);
        buf_str(b, ",\"detail\":"), js(b, f->detail);
        buf_str(b, "}");
        free(l.data);
    }
    buf_str(b, "],\"comparisons\":[");
    for (size_t i = 0; i < t->cmps.len; i++) {
        const Cmp *c = &t->cmps.data[i];
        buf_printf(b, "%s{\"step\":%u,\"size\":%u,\"la\":%u,\"lb\":%u,\"equal\":%s", SEP(i), c->step, c->size, c->la, c->lb,
                   c->taken == 1 ? "true" : "false");
        if (c->fn) {
            buf_str(b, ",\"a\":"), js(b, c->sa);
            buf_str(b, ",\"b\":"), js(b, c->sb);
            buf_str(b, ",\"fn\":true}");
        } else {
            buf_printf(b, ",\"a\":\"0x%llx\",\"b\":\"0x%llx\"}", H(c->a), H(c->b));
        }
    }
    buf_str(b, "]");
}

static void json_rest(const Trace *t, Buf *b) {
    buf_str(b, ",\"names\":[");
    for (size_t i = 0; i < t->names.len; i++) buf_str(b, SEP(i)), js(b, t->names.data[i]);
    buf_str(b, "],\"code\":[");
    for (size_t i = 0; i < t->code.len; i++) {
        const Code *c = &t->code.data[i];
        char x[200], w[300];
        x86_format(&c->in, c->pc, x, sizeof x);
        describe_addr(t, c->pc, w, sizeof w);
        buf_printf(b, "%s[%llu,", SEP(i), H(c->pc));
        js(b, x), buf_str(b, ","), js(b, w);
        buf_printf(b, ",%d,%u]", in_program(t, c->pc), c->in.kind);
    }
    buf_str(b, "],\"regions\":[");
    for (size_t i = 0; i < t->regions.len; i++) {
        const Region *r = &t->regions.data[i];
        buf_printf(b, "%s[%llu,%llu,\"%s\",", SEP(i), H(r->lo), H(r->hi), r->perm);
        js(b, r->name), buf_str(b, "]");
    }
    buf_str(b, "],\"sources\":[");
    for (size_t i = 0; i < t->sources.len; i++) buf_str(b, SEP(i)), js(b, t->sources.data[i].name);
    buf_str(b, "],\"chunks\":[");
    for (size_t i = 0; i < t->chunks.len; i++) {
        const Chunk *c = &t->chunks.data[i];
        buf_printf(b, "%s[%llu,%u,%u,%u,%u,%u]", SEP(i), H(c->addr), c->src, c->srcoff, c->base, c->len, c->step);
    }
    buf_str(b, "],\"input\":"), buf_json(b, (char *)t->input.data, t->input.len);
    buf_str(b, ",\"output\":"), buf_json(b, (char *)t->output.data, t->output.len > 65536 ? 65536 : t->output.len);
    buf_str(b, ",\"calls\":[");
    for (size_t i = 0; i < t->calls.len; i++) {
        const Call *c = &t->calls.data[i];
        buf_printf(b, "%s[%u,%u,%u,%u,%d]", SEP(i), c->step, c->end, c->depth, c->name, c->hijacked);
    }
    buf_str(b, "],\"syscalls\":[");
    for (size_t i = 0; i < t->syscalls.len; i++) {
        const Sys *s = &t->syscalls.data[i];
        buf_printf(b, "%s[%u,%u,%lld,%llu,%llu,%llu]", SEP(i), s->step, s->name, (long long)s->ret, H(s->arg[0]), H(s->arg[1]),
                   H(s->arg[2]));
    }
    buf_str(b, "],\"heap\":[");
    for (size_t i = 0; i < t->heap.len; i++) {
        const Chunkh *h = &t->heap.data[i];
        buf_printf(b, "%s[%llu,%llu,%u,%lld,%u]", SEP(i), H(h->ptr), H(h->size), h->step,
                   h->freed == NONE ? -1LL : (long long)h->freed, h->site);
    }
    buf_str(b, "]");
}

/* ------------------------------------------------------------------ html -- */

/* The step data, column by column so that similar numbers sit together. */
static void pack(const Trace *t, Buf *b) {
    buf_varint(b, t->steps.len);
    i64 prev = 0;
    for (size_t i = 0; i < t->steps.len; i++) buf_svarint(b, (i64)t->steps.data[i] - prev), prev = t->steps.data[i];

    buf_varint(b, t->base.len);
    for (size_t i = 0; i < t->base.len; i++) {
        buf_varint(b, t->base.data[i].addr / PAGE);
        buf_put(b, t->data.data + t->base.data[i].off, PAGE);
    }

#define COLUMN(vec, type, expr)                                                 \
    prev = 0;                                                                   \
    for (size_t i = 0; i < (vec).len; i++) {                                    \
        const type *x = &(vec).data[i];                                         \
        i64 v = (i64)(expr);                                                    \
        buf_svarint(b, v - prev), prev = v;                                     \
    }
    buf_varint(b, t->writes.len);
    COLUMN(t->writes, Write, x->step)
    COLUMN(t->writes, Write, x->addr)
    COLUMN(t->writes, Write, x->len)
    for (size_t i = 0; i < t->writes.len; i++)
        buf_put(b, t->data.data + t->writes.data[i].off, t->writes.data[i].len);

    buf_varint(b, t->taints.len);
    COLUMN(t->taints, TaintRun, x->step)
    COLUMN(t->taints, TaintRun, x->addr)
    COLUMN(t->taints, TaintRun, x->len)
    COLUMN(t->taints, TaintRun, x->label)

    buf_varint(b, t->labels.len);
    for (size_t i = 0; i < t->labels.len; i++) {
        const Label *l = &t->labels.data[i];
        buf_varint(b, l->n);
        for (u32 k = 0; k < l->n; k++) {
            Range r = t->ranges.data[l->off + k];
            buf_varint(b, r.lo), buf_varint(b, r.hi - r.lo);
        }
    }

    buf_varint(b, t->flows.len);
    COLUMN(t->flows, Flow, x->step)
    COLUMN(t->flows, Flow, x->dst)
    COLUMN(t->flows, Flow, x->len)
    COLUMN(t->flows, Flow, x->kind)
    COLUMN(t->flows, Flow, x->nsrc)
    prev = 0;
    for (size_t i = 0; i < t->flows.len; i++)
        for (int k = 0; k < t->flows.data[i].nsrc; k++) {
            Span s = t->flows.data[i].src[k];
            buf_svarint(b, (i64)s.addr - prev), prev = (i64)s.addr;
            buf_varint(b, s.len);
        }
}

/* Small LZ77: (literal count, literals, match length, distance)*, all varints.
 * Match length 0 ends the stream. The decoder is ten lines of JavaScript. */
static void compress(const u8 *in, size_t n, Buf *out) {
    enum { BITS = 16, MIN = 6, WINDOW = 1 << 20 };
    u32 *head = xcalloc(1 << BITS, sizeof *head); /* position + 1 */
    u32 *chain = xcalloc(n ? n : 1, sizeof *chain);
    size_t lit = 0, i = 0;
    while (i + MIN <= n) {
        u32 h;
        memcpy(&h, in + i, 4);
        h = (h ^ (u32)in[i + 4] << 11 ^ (u32)in[i + 5] << 19) * 2654435761u >> (32 - BITS);
        size_t best = 0, dist = 0;
        int tries = 24;
        for (u32 p = head[h]; p && i - (p - 1) <= WINDOW && tries--; p = chain[p - 1]) {
            size_t q = p - 1, k = 0;
            if (best && in[q + best] != in[i + best]) continue;
            while (i + k < n && in[q + k] == in[i + k]) k++;
            if (k > best) best = k, dist = i - q;
            if (i + best >= n) break;
        }
        chain[i] = head[h], head[h] = (u32)i + 1;
        if (best < MIN) { i++; continue; }
        buf_varint(out, i - lit);
        buf_put(out, in + lit, i - lit);
        buf_varint(out, best), buf_varint(out, dist);
        for (size_t end = i + best, k = i + 1; k < end; k++) {
            if (k + MIN > n || best > 512) continue;
            memcpy(&h, in + k, 4);
            h = (h ^ (u32)in[k + 4] << 11 ^ (u32)in[k + 5] << 19) * 2654435761u >> (32 - BITS);
            chain[k] = head[h], head[h] = (u32)k + 1;
        }
        i += best;
        lit = i;
    }
    buf_varint(out, n - lit);
    buf_put(out, in + lit, n - lit);
    buf_varint(out, 0);
    free(head), free(chain);
}

static void base64(const u8 *p, size_t n, Buf *out) {
    static const char a[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (size_t i = 0; i < n; i += 3) {
        u32 v = (u32)p[i] << 16 | (i + 1 < n ? (u32)p[i + 1] << 8 : 0) | (i + 2 < n ? p[i + 2] : 0);
        char q[4] = {a[v >> 18], a[v >> 12 & 63], i + 1 < n ? a[v >> 6 & 63] : '=', i + 2 < n ? a[v & 63] : '='};
        buf_put(out, q, 4);
    }
}

/* viewer.html, embedded by the Makefile. */
extern const char viewer_start[], viewer_end[];

void report_html(const Trace *t, const char *path) {
    Buf raw = {0}, lz = {0}, b64 = {0}, meta = {0};
    pack(t, &raw);
    compress(raw.data, raw.len, &lz);
    base64(lz.data, lz.len, &b64);
    report_json(t, &meta);
    json_rest(t, &meta);
    buf_printf(&meta, ",\"rawSize\":%zu}", raw.len);

    const char *end = viewer_end;
    const char *a = memmem(viewer_start, (size_t)(end - viewer_start), "@@META@@", 8);
    const char *c = memmem(viewer_start, (size_t)(end - viewer_start), "@@DATA@@", 8);
    if (!a || !c) die("the embedded viewer is damaged");
    FILE *f = fopen(path, "w");
    if (!f) die("%s: %s", path, strerror(errno));
    fwrite(viewer_start, 1, (size_t)(a - viewer_start), f);
    fwrite(meta.data, 1, meta.len, f);
    fwrite(a + 8, 1, (size_t)(c - a - 8), f);
    fwrite(b64.data, 1, b64.len, f);
    fwrite(c + 8, 1, (size_t)(end - c - 8), f);
    if (fclose(f)) die("%s: %s", path, strerror(errno));
    free(raw.data), free(lz.data), free(b64.data), free(meta.data);
}
