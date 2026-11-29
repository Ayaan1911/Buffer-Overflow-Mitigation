/* Linux x86-64 address observations; no attack-success inference. */
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
int main(void) {
    volatile unsigned char local = 0;
    printf("code=%" PRIxPTR " stack=%" PRIxPTR "\n",
           (uintptr_t)&main, (uintptr_t)&local);
    return 0;
}
