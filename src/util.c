#include "util.h"
#include <stdarg.h>

void die(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    fputs("bloodline: ", stderr);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
    exit(2);
}

void *xrealloc(void *p, size_t n) {
    void *q = realloc(p, n ? n : 1);
    if (!q) die("out of memory (%zu bytes)", n);
    return q;
}

void *xcalloc(size_t n, size_t size) {
    void *q = calloc(n ? n : 1, size ? size : 1);
    if (!q) die("out of memory (%zu x %zu bytes)", n, size);
    return q;
}

char *xstrdup(const char *s) {
    size_t n = strlen(s) + 1;
    return memcpy(xrealloc(NULL, n), s, n);
}

void buf_put(Buf *b, const void *p, size_t n) {
    if (!n) return;
    if (b->len + n > b->cap) {
        while (b->len + n > b->cap) b->cap = b->cap ? b->cap * 2 : 256;
        b->data = xrealloc(b->data, b->cap);
    }
    memcpy(b->data + b->len, p, n);
    b->len += n;
}

void buf_str(Buf *b, const char *s) { buf_put(b, s, strlen(s)); }

void buf_printf(Buf *b, const char *fmt, ...) {
    char tmp[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(tmp, sizeof tmp, fmt, ap);
    va_end(ap);
    if (n < 0) return;
    buf_put(b, tmp, (size_t)n < sizeof tmp ? (size_t)n : sizeof tmp - 1);
}

void buf_varint(Buf *b, u64 v) {
    u8 t[10];
    size_t n = 0;
    do {
        t[n] = v & 0x7f;
        v >>= 7;
        if (v) t[n] |= 0x80;
        n++;
    } while (v);
    buf_put(b, t, n);
}

void buf_svarint(Buf *b, i64 v) { buf_varint(b, ((u64)v << 1) ^ (u64)(v >> 63)); }

void buf_json(Buf *b, const char *s, size_t n) {
    buf_str(b, "\"");
    for (size_t i = 0; i < n; i++) {
        u8 c = (u8)s[i];
        /* '<' is escaped so the JSON can sit inside a <script> element. Bytes
         * above 0x7e become U+0080..U+00FF: one character per byte. */
        if (c < 0x20 || c > 0x7e || c == '"' || c == '\\' || c == '<')
            buf_printf(b, "\\u%04x", c);
        else
            buf_put(b, &c, 1);
    }
    buf_str(b, "\"");
}

static u64 mix(u64 k) {
    k ^= k >> 33;
    k *= 0xff51afd7ed558ccdULL;
    k ^= k >> 33;
    k *= 0xc4ceb9fe1a85ec53ULL;
    return k ^ k >> 33;
}

static size_t map_slot(const Map *m, u64 k) {
    size_t i = mix(k) & (m->cap - 1);
    while (m->used[i] && m->key[i] != k) i = (i + 1) & (m->cap - 1);
    return i;
}

u32 *map_get(const Map *m, u64 k) {
    if (!m->cap) return NULL;
    size_t i = map_slot(m, k);
    return m->used[i] ? &m->val[i] : NULL;
}

void map_put(Map *m, u64 k, u32 v) {
    if (m->len * 10 >= m->cap * 7) {
        Map n = {.cap = m->cap ? m->cap * 2 : 64};
        n.key = xcalloc(n.cap, sizeof *n.key);
        n.val = xcalloc(n.cap, sizeof *n.val);
        n.used = xcalloc(n.cap, 1);
        for (size_t i = 0; i < m->cap; i++)
            if (m->used[i]) {
                size_t j = map_slot(&n, m->key[i]);
                n.used[j] = 1, n.key[j] = m->key[i], n.val[j] = m->val[i];
            }
        n.len = m->len;
        map_free(m);
        *m = n;
    }
    size_t i = map_slot(m, k);
    if (!m->used[i]) m->used[i] = 1, m->key[i] = k, m->len++;
    m->val[i] = v;
}

void map_free(Map *m) {
    free(m->key);
    free(m->val);
    free(m->used);
    memset(m, 0, sizeof *m);
}
