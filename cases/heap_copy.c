/* Deliberately unsafe unless compiled with LAB_FIXED. Local lab only. */
#include "common.h"
static LAB_NOINLINE uint32_t process(const char *input) {
    lab_validate(input);
    unsigned char *buffer = calloc(LAB_CAPACITY, 1);
    if (!buffer) { fputs("allocation failed\n", stderr); exit(70); }
    strcpy((char *)buffer, input);
    uint32_t digest = lab_digest(buffer);
    free(buffer);
    return digest;
}
LAB_MAIN(process)
