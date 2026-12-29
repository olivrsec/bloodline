/* Reads "address hexbytes" lines, prints "address length text" for each. */
#include "../src/x86.h"
int main(void) {
    char line[256];
    while (fgets(line, sizeof line, stdin)) {
        char *q;
        u64 pc = strtoull(line, &q, 16);
        u8 code[16];
        size_t n = 0;
        unsigned b;
        for (int adv; n < 16 && sscanf(q, " %2x%n", &b, &adv) == 1; q += adv) code[n++] = (u8)b;
        Insn in;
        char text[128] = "(bad)";
        int len = x86_decode(code, n, &in);
        if (len) x86_format(&in, pc, text, sizeof text);
        printf("%llx\t%d\t%s\n", (unsigned long long)pc, len, text);
    }
}
