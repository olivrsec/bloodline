/* Uses an input byte as an array index with no bounds check. */
#include <stdio.h>
#include <unistd.h>
int main(void) {
    static int table[16];
    unsigned char idx;
    if (read(0, &idx, 1) != 1) return 1;
    table[idx] = 0x41414141;     /* idx can reach far past the table */
    printf("%d\n", table[0]);
    return 0;
}
