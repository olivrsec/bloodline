/* Copies input into a 16-byte heap buffer with no length check. */
#include <stdio.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
int main(void) {
    char *buf = malloc(16);
    char line[256];
    ssize_t n = read(0, line, sizeof line - 1);
    if (n < 0) return 1;
    line[n] = 0;
    strcpy(buf, line);          /* overruns buf when the input is longer than 15 */
    printf("stored: %s\n", buf);
    free(buf);
    return 0;
}
