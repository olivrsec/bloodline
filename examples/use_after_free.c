/* Keeps using a record after freeing it. */
#include <stdio.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
struct session { char user[32]; int admin; };
int main(void) {
    struct session *s = malloc(sizeof *s);
    s->admin = 0;
    free(s);                    /* freed, but still read below */
    read(0, s->user, 32);
    if (s->admin) puts("welcome, admin");
    else puts("hello, user");
    return 0;
}
