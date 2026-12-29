/* Feed the decoder random and adversarial bytes. It must never read out of
 * bounds or loop forever: it only ever sees up to 15 bytes and must report a
 * length within what it was given. Run under -fsanitize=address,undefined. */
#include "../src/x86.h"
#include <time.h>
int main(int argc, char **argv) {
    unsigned long seed = argc > 1 ? strtoul(argv[1], 0, 0) : (unsigned long)time(0);
    unsigned long iters = argc > 2 ? strtoul(argv[2], 0, 0) : 20000000;
    srandom(seed);
    char text[256];
    for (unsigned long i = 0; i < iters; i++) {
        u8 buf[15];
        size_t n = 1 + (size_t)(random() % 15);
        for (size_t k = 0; k < n; k++) buf[k] = (u8)random();
        /* Bias towards prefixes and escape bytes, where the hard paths live. */
        if (i % 3) buf[0] = (u8)"\x0f\x66\xf2\xf3\x48\xc4\xc5\x62\x67\x64\x65\xf0\xd8\xd9\xdd"[random() % 15];
        Insn in;
        int len = x86_decode(buf, n, &in);
        if (len < 0 || (size_t)len > n) { printf("BAD len %d for n %zu seed %lu iter %lu\n", len, n, seed, i); return 1; }
        if (len) x86_format(&in, 0x400000, text, sizeof text); /* must not crash */
    }
    printf("ok: %lu iterations from seed %lu, no out-of-bounds length\n", iters, seed);
    return 0;
}
