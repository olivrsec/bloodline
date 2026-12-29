/* Loop writes one element past the end of the array. */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
int main(void) {
    int n = 8;
    int *a = malloc(n * sizeof *a);
    unsigned char len;
    read(0, &len, 1);
    for (int i = 0; i <= (len & 15); i++) a[i] = i;   /* <= and mask of 15 both overrun */
    printf("%d\n", a[0]);
    free(a);
    return 0;
}
