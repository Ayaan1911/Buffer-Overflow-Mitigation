#ifndef LAB_COMMON_H
#define LAB_COMMON_H
#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LAB_CAPACITY 32
#if defined(__GNUC__) || defined(__clang__)
#define LAB_NOINLINE __attribute__((noinline))
#else
#define LAB_NOINLINE
#endif

/* Observable per-call work prevents loop-invariant call hoisting at O2. */
static volatile uint64_t lab_operations = 0;
static void lab_validate(const char *input) {
    ++lab_operations;
#ifdef LAB_FIXED
    if (strlen(input) >= LAB_CAPACITY) {
        fputs("INPUT_REJECTED: capacity is 31 characters plus NUL\n", stderr);
        exit(2);
    }
#else
    (void)input;
#endif
}

/* Consume the buffer so the copy is not merely dead code. */
static LAB_NOINLINE uint32_t lab_digest(const unsigned char *data) {
    uint32_t value = UINT32_C(2166136261);
    for (size_t i = 0; i < LAB_CAPACITY; ++i) {
        value ^= data[i];
        value *= UINT32_C(16777619);
    }
    return value;
}

static unsigned long lab_iterations(int argc, char **argv) {
    if (argc != 2 && argc != 3) {
        fputs("usage: case INPUT [ITERATIONS]\n", stderr);
        exit(64);
    }
    if (argc == 2) return 1;
    char *end = NULL;
    errno = 0;
    unsigned long count = strtoul(argv[2], &end, 10);
    if (errno || !argv[2][0] || *end || count < 1 || count > 10000000UL) {
        fputs("invalid iteration count\n", stderr);
        exit(64);
    }
    return count;
}

#define LAB_MAIN(PROCESS) \
int main(int argc, char **argv) { \
    unsigned long count = lab_iterations(argc, argv); \
    uint64_t total = 0; \
    for (unsigned long i = 0; i < count; ++i) total += PROCESS(argv[1]); \
    printf("OK checksum=%" PRIu64 " operations=%" PRIu64 "\n", total, lab_operations); \
    return 0; \
}
#endif
