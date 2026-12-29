/* Small shared helpers: integer names, checked allocation, growable arrays. */
#ifndef BL_UTIL_H
#define BL_UTIL_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int32_t i32;
typedef int64_t i64;

void die(const char *fmt, ...) __attribute__((format(printf, 1, 2), noreturn));
void *xrealloc(void *p, size_t n);
void *xcalloc(size_t n, size_t size);
char *xstrdup(const char *s);

/* VEC(int) v = {0}; vec_push(&v, 3); v.data[0]; v.len; */
#define VEC(T) struct { T *data; size_t len, cap; }
#define vec_push(v, x)                                                          \
    do {                                                                        \
        if ((v)->len == (v)->cap) {                                             \
            (v)->cap = (v)->cap ? (v)->cap * 2 : 16;                            \
            (v)->data = xrealloc((v)->data, (v)->cap * sizeof *(v)->data);      \
        }                                                                       \
        (v)->data[(v)->len++] = (x);                                            \
    } while (0)

typedef VEC(u8) Buf;
void buf_put(Buf *b, const void *p, size_t n);
void buf_str(Buf *b, const char *s);
void buf_printf(Buf *b, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
void buf_varint(Buf *b, u64 v);
void buf_svarint(Buf *b, i64 v); /* zigzag */
void buf_json(Buf *b, const char *s, size_t n); /* quoted and escaped */

/* Hash map from u64 to u32. Key 0 is allowed. */
typedef struct { u64 *key; u32 *val; u8 *used; size_t cap, len; } Map;
u32 *map_get(const Map *m, u64 k);       /* NULL when absent */
void map_put(Map *m, u64 k, u32 v);
void map_free(Map *m);
#endif
