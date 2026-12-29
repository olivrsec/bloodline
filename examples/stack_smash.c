/* The classic: a fixed stack buffer and an unbounded read. */
#include <stdio.h>
#include <unistd.h>
void handle(void) {
    char name[64];
    read(0, name, 512);         /* writes past name, over the return address */
    printf("hi %s\n", name);
}
int main(void) { handle(); return 0; }
