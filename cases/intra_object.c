/* A bounded local data-corruption goal, not a shell/control-flow payload. */
#include "common.h"
static LAB_NOINLINE int marker_changed(const volatile unsigned char *marker) {
    for (size_t i = 0; i < 16; ++i)
        if (marker[i] != 0x5a) return 1;
    return 0;
}
static LAB_NOINLINE uint32_t process(const char *input) {
    struct {
        unsigned char buffer[LAB_CAPACITY];
        unsigned char marker[16];
    } frame;
    memset(&frame, 0, sizeof(frame));
    memset(frame.marker, 0x5a, sizeof(frame.marker));
    lab_validate(input);
    strcpy((char *)frame.buffer, input);
    if (marker_changed(frame.marker))
        puts("GOAL_REACHED:adjacent_marker");
    return lab_digest(frame.buffer);
}
LAB_MAIN(process)
