/* A program that does the bounded thing, so the tool should find nothing. */
#include <stdio.h>
#include <string.h>
#include <unistd.h>
int main(void) {
    char buf[64];
    ssize_t n = read(0, buf, sizeof buf - 1);
    if (n < 0) return 1;
    buf[n] = 0;
    size_t len = strnlen(buf, sizeof buf);
    printf("read %zu bytes\n", len);
    return 0;
}
