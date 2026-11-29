"""Explicit experimental flags; baseline is deliberately unhardened."""
COMMON = [
    "-std=c11", "-O2", "-g", "-Wall", "-Wextra", "-Werror=cpp", "-fno-omit-frame-pointer",
    "-fno-stack-protector", "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=0",
    "-fno-pie", "-no-pie", "-fcf-protection=none",
    "-Wl,-z,norelro", "-Wl,-z,lazy", "-Wl,-z,execstack",
]
PROFILES = {
    "baseline": [],
    "stack": ["-fstack-protector-strong"],
    "fortify": ["-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=3"],
    "nx": ["-Wl,-z,noexecstack"],
    "pie": ["-fPIE", "-pie"],
    "relro": ["-Wl,-z,relro", "-Wl,-z,now"],
    "hardened": [
        "-fstack-protector-strong", "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=3",
        "-fPIE", "-pie", "-Wl,-z,relro", "-Wl,-z,now", "-Wl,-z,noexecstack",
    ],
    "asan": [
        "-Wl,-z,noexecstack", "-fsanitize=address,undefined",
        "-fno-sanitize-recover=all",
    ],
}
CASES = ("stack_copy", "heap_copy", "intra_object")
VARIANTS = ("vulnerable", "fixed")
VALID_INPUTS = {"empty": "", "short": "hello", "boundary": "A" * 31}
BAD_INPUTS = {"overflow_40": "A" * 40, "overflow_256": "A" * 256}
