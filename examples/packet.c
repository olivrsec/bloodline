/* A toy binary protocol parser, the kind that shows up in real services.
 *
 * Wire format:   "PKT1" | len (1 byte) | token (8 bytes) | body (len bytes)
 *
 * The bug: the body is copied into a fixed 32-byte buffer using the attacker's
 * length field, with no check that it fits. A classic length-field heap overflow.
 * There is also a secret token the parser compares the input against, so the
 * Compares panel in the viewer reveals what it was looking for. */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>

static int check_token(const char *got) {
    return strcmp(got, "s3cr3t!!") == 0;   /* 8-byte shared secret */
}

int main(void) {
    unsigned char hdr[13];
    if (read(0, hdr, sizeof hdr) != sizeof hdr) return 1;
    if (memcmp(hdr, "PKT1", 4) != 0) { puts("bad magic"); return 1; }

    unsigned len = hdr[4];
    char token[9];
    memcpy(token, hdr + 5, 8);
    token[8] = 0;

    char *body = malloc(32);
    read(0, body, len);                     /* len is attacker-controlled, body is 32 */
    body[len < 256 ? len : 255] = 0;

    if (check_token(token)) printf("authenticated: %s\n", body);
    else printf("rejected, token was %s\n", token);
    free(body);
    return 0;
}
