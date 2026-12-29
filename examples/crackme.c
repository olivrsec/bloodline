/* A license check whose secret is NOT stored in plain text: it is decoded at
 * run time by XORing an obfuscated blob. Static strings in the binary show
 * nothing useful. But bloodline sees the real comparison as it happens, so the
 * Compares panel reveals the decoded key the moment strcmp runs. A reverse-
 * engineering aid, not just a bug finder. */
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(void) {
    /* "BL00DLINE-2026" XOR 0x5a, so the plaintext never appears in the binary. */
    static const unsigned char blob[] = {
        0x18, 0x16, 0x6a, 0x6a, 0x1e, 0x16, 0x13, 0x14, 0x1f, 0x77, 0x68, 0x6a, 0x68, 0x6c, 0x5a };
    char secret[sizeof blob];
    for (size_t i = 0; i + 1 < sizeof blob; i++) secret[i] = blob[i] ^ 0x5a;
    secret[sizeof blob - 1] = 0;

    char guess[64] = {0};
    ssize_t n = read(0, guess, sizeof guess - 1);
    if (n > 0 && guess[n - 1] == '\n') guess[n - 1] = 0;

    if (strcmp(guess, secret) == 0) puts("access granted");
    else puts("access denied");
    return 0;
}
