# Experimental methodology

## Question

How do selected defenses behave for the defined synthetic memory-error cases, and what cost do the selected configurations introduce on the same valid workload?

This is integration and evaluation of existing mechanisms. The sampled inputs and programs cannot establish comprehensive memory safety.

## Cases and variants

All copy buffers hold 32 bytes including the terminating NUL. Inputs of length 0, 5, and 31 are valid. Oversized inputs have length 40 or 256.

- stack_copy: unchecked strcpy into a local array.
- heap_copy: unchecked strcpy into a 32-byte allocation.
- intra_object: unchecked strcpy into a struct member adjacent to a marker. Only length 40 is used as the oversized input, so the marker goal remains inside the enclosing 48-byte object.
- layout_probe: address observation only; no vulnerability or attack-success claim.

LAB_FIXED validates strlen(input) before the copy. The same valid inputs must preserve the same exact checksum for every variant/profile. Size checks reject oversized input with exit 2 and INPUT_REJECTED. Inputs currently contain ASCII with no embedded NUL. Binary input parsing and integer-length bugs are outside this test suite.

Undefined behavior in vulnerable variants is intentional. It can differ with optimization and toolchain versions. The baseline must reproduce the marker goal, and the ASan diagnostic profile must diagnose the stack and heap overflow before evaluation is accepted.

## Profiles

The same O2 optimization and source are used throughout. See bomlab/profiles.py and the manifest for exact ordered flags. Options explicitly disable several distribution defaults in the experimental baseline, including lazy binding as an explicit control. Ubuntu GCC was observed to enable immediate binding for PIE without this reset; individual-profile isolation is verified rather than inferred. Individual profiles change one named mechanism; combined hardening enables stack protector, FORTIFY=3, PIE, non-executable stack, and full RELRO.

ASLR remains an observed operating-system setting, not a compiler flag. PIE permits randomization of the main executable when the OS enables it. There is no system-wide toggle and no ASLR-off attack comparison in this release.

Requested settings are verified on every executable using readelf headers, program segments, dynamic entries, and symbols. Binary properties do not establish attack prevention. Presence of a canary/fortified-copy symbol only establishes instrumentation in that binary, not protection of every operation.

Compilation failures are recorded as unsupported. Property mismatches are verification_failed. Neither is counted as a successful security result. The command exits unsuccessfully if a core profile cannot be built or verified.

## Outcomes and attribution

The runner saves stdout, stderr, exit status, timeout status, case, profile, variant, input name/length, and trial index. It does not label SIGSEGV as successful mitigation. A marker proves the specifically defined local data-corruption goal, even if a later crash occurs.

Diagnostic text is evidence for a reported violation; under combined defenses, the first observed report does not establish that other layers would have failed. NX/RELRO properties have no matching execution/GOT attack goal in this initial release. The layout probe measures address variation, not exploit resistance.

Behavioral trials have a two-second wall-time limit. Valid inputs run once per binary; oversized inputs repeat three times by default. Report counts are observations, not distinct vulnerability counts. Do not collapse repeated observations into a universal protection percentage.

## Performance

Only benign inputs are benchmarked. Every executable performs the same number of internal operations and must produce the exact expected checksum and operation count. A volatile per-operation counter inside the non-inlined operation prevents the compiler from hoisting a pure call out of the repetition loop. Counter and checksum work are part of the measured workload, so results are not isolated strcpy costs. Each binary gets one warm-up. The controller shuffles measured runs with a recorded seed.

Record all samples, median wall time, median absolute deviation, and maximum observed peak resident memory. Runtime overhead is 100 * (profile_median - baseline_median) / baseline_median for the matching source variant and workload. RSS change uses the same matched baseline.

Wall time includes interpreter launch preparation, operating-system process launch, GNU time, and program execution. It is useful for these workloads, not a general compiler-overhead claim. Very small timings and CI noise can make overhead negative. Increase operations and repeat on an otherwise idle, documented VM before drawing conclusions.

ASan/UBSan results stay separate. Allocator RSS granularity and the very small working set can hide memory differences; report unavailable readings and limitations rather than invent precision.

## Execution boundaries

The framework refuses root and requires Linux x86-64. Child processes do not inherit tokens, preload hooks, or arbitrary host environment variables. The controller sets CPU/file/descriptor limits, disables core dumps, and kills a child's process group on timeout. Limits are containment aids, not a VM boundary.

Use a disposable VM for local experiments, without sensitive shared folders. No SUID programs, elevated-privilege demonstrations, host ASLR changes, real notifications, network attacks, or executable payloads are needed.

## Evidence

Each evaluation rebuilds from the current source and records compiler versions, Python/platform/libc, kernel ASLR setting, Git commit, exact commands, build diagnostics, source hashes, binary hashes, raw trials, and benchmark parameters/samples. A clean rerun reproduces the setup; timing samples will naturally vary.

CFI, shadow stacks, fuzzing, and code-reuse experiments must be separately designed and validated before being claimed.
