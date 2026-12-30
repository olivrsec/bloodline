/* Heartbleed-style memory disclosure: the program sends a buffer it only
 * partly filled, so the untouched bytes leak whatever was left in the heap. */
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(void) {
    char *old = malloc(64);
    memset(old, 'A', 64);       /* leave recognisable data behind in the heap */
    free(old);

    char in[8];
    if (read(0, in, sizeof in) < 0) return 1;

    char *msg = malloc(64);     /* reuses the freed chunk: still full of 'A's */
    memcpy(msg, in, 8);         /* only the first 8 bytes are initialised... */
    write(1, msg, 64);          /* ...but all 64 go out, leaking 56 stale bytes */
    free(msg);
    return 0;
}
