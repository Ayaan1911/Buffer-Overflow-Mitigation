/* Deliberately unsafe unless compiled with LAB_FIXED. Local lab only. */
#include "common.h"
static LAB_NOINLINE uint32_t process(const char *input) {
    unsigned char buffer[LAB_CAPACITY] = {0};
    lab_validate(input);
    strcpy((char *)buffer, input); /* LAB_FIXED guards length before this write. */
    return lab_digest(buffer);
}
LAB_MAIN(process)
