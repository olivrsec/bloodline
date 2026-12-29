#include <stdlib.h>
#include <unistd.h>
int main(void) {
    char *a = malloc(64);
    char *b = malloc(64);
    read(0, a, 64);
    free(a);
    free(b);
    free(a);                    /* second free of the same chunk */
    (void)b;
    return 0;
}
