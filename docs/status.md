# Implementation status

## Classroom demo

- Offline browser memory visualization with stepping and input presets.
- Simulated bounds checks, canary checks, FORTIFY and ASan coverage examples.
- Defense-layer explanations and a six-scene teacher walkthrough.
- Schema-checked import of actual runner results with provenance and validation status.
- No installation needed for the presentation; see [demo guide](demo-guide.md).
- Browser simulation and imported recorded measurements are labelled separately.

## Implemented; verify against the latest Actions run

- Stack, heap, and intra-object C cases, plus corrected variants.
- Explicit individual and combined build profiles.
- ELF property verification, source/binary hashes, exact configuration capture.
- Automated behavioral checks and repeated oversized trials.
- ASan/UBSan diagnostics and address-layout observations.
- Benign workload runtime/RSS measurement and standalone reports.
- Controller regression tests and GCC/Clang CI.

## Pending

- Local D: workspace access and installation/verification of a Linux VM.
- Fuzzing, corpus limits, and crash deduplication.
- Optional CFI and hardware shadow stacks after compatibility checks.
- Additional attack-goal demonstrations if the rubric requires them.
- Final controlled local performance measurements and academic report.

This file describes implementation scope, not proof that a particular run passed. Consult the exact workflow run and its artifacts. No performance numbers are claimed here.
