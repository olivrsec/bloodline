/* Passes input straight to printf as the format. */
#include <stdio.h>
#include <unistd.h>
int main(void) {
    char buf[128];
    ssize_t n = read(0, buf, sizeof buf - 1);
    if (n < 0) return 1;
    buf[n] = 0;
    printf(buf);                /* %p and %n act on the stack */
    return 0;
}
