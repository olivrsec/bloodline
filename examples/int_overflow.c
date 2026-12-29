/* A size computed from the input overflows 32-bit, so a tiny buffer is allocated
 * but a large copy is performed: a classic integer-overflow heap overflow.
 *
 * count is read as a 32-bit value. count * 16 wraps when count > 0x10000000,
 * so malloc gets a small size while the loop below writes count*16 bytes. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(void) {
    unsigned char hdr[4];
    if (read(0, hdr, 4) != 4) return 1;
    unsigned count = hdr[0] | hdr[1] << 8 | hdr[2] << 16 | hdr[3] << 24;

    unsigned size = count * 16u;          /* wraps for large count */
    char *buf = malloc(size);
    if (!buf) return 1;

    for (unsigned i = 0; i < count && i < size + 64; i++) buf[i] = (char)i;  /* overruns buf */
    printf("allocated %u bytes for %u items\n", size, count);
    free(buf);
    return 0;
}
