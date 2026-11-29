# Buffer Overflow Mitigation Lab

## Start here: teacher demo

For the classroom presentation, open **demo/index.html** in your browser, or
double-click **demo/Open-Demo.cmd** on Windows. Download/extract the repository
on D: and keep the demo files together. No installation or server is required.

The offline demo includes a byte-by-byte memory visualization, defense selection,
normal/boundary/oversized inputs, a six-scene teacher walkthrough, and a viewer
for actual runner results.json files. The visualization is explicitly simulated;
measured outcomes and costs are shown only from imported experiment files.

See [teacher demo guide](docs/demo-guide.md). The Linux experiment engine below
is separate and optional for this conceptual demonstration.

Reproducible experiments comparing selected C buffer-overflow defenses on Linux x86-64. Built for the CYE551 Phase-II implementation following the revised Phase-I design.

The project integrates existing defenses and measures their behavior. It does not introduce a new memory-safety mechanism or claim universal exploit prevention.

## Quick start

Use an isolated Linux x86-64 VM and an ordinary user account. Python 3.10+, GCC or Clang, binutils/readelf, Git, and GNU time are required. No Python packages, GPU, database, or paid API are needed.

    python3 -m bomlab doctor --cc gcc
    python3 -m unittest discover -s tests -v
    python3 -m bomlab evaluate --cc gcc
    python3 -m bomlab evaluate --cc clang

Open results/gcc/report.html or results/clang/report.html after evaluation. Each directory also contains raw results.json, manifest.json, security.csv, and benchmarks.csv.

Evaluation rebuilds every binary, verifies its properties, checks valid-input output, checks fixed-input rejection, tests known diagnostic cases, and only then benchmarks.

## What is implemented

- Three local C examples: stack copy, heap copy, and adjacent data within a struct.
- Vulnerable and corrected builds of each example. LAB_FIXED enables a length check in the same source so the relevant change is visible.
- Eight explicit build profiles: baseline, stack protector, FORTIFY, NX, PIE, full RELRO, combined hardening, and ASan/UBSan.
- ELF verification with readelf, compiler commands and diagnostics, source and binary SHA-256 hashes.
- Automated valid/boundary/oversized inputs with repeated oversized trials.
- A positive, harmless corruption goal: changing an adjacent marker. Other samples diagnose memory errors; they do not establish control-flow hijacking.
- Separate observations of code and stack addresses across fresh processes. System-wide ASLR is never changed.
- Repeated benign workloads, randomized order, warm-ups, median runtime, MAD, and peak RSS.
- Standalone HTML reports and JSON/CSV evidence.
- GCC and Clang evaluation on GitHub-hosted Ubuntu runners.

## What the results mean

The baseline deliberately disables selected protections, including an executable stack. This is for the lab only. No executable payload is included or run.

| Classification | Meaning |
| --- | --- |
| normal | Valid input produced the exact expected checksum and exit status |
| input_rejected | The input-size guard rejected the input with the defined status |
| detected_asan / detected_ubsan | A corresponding diagnostic was observed |
| detected_stack_protector / detected_fortify | The corresponding runtime reported a violation |
| goal_reached | The adjacent-marker corruption goal was positively observed |
| crash_unclassified | Abnormal termination without enough evidence to attribute it |
| no_observed_violation | The test did not report a violation; this is not a safety claim |
| timeout | Execution exceeded the limit |
| regression_failure | Valid-input behavior was incorrect |
| unsupported / verification_failed | The configuration could not be built or verified |

A crash is not counted as proof of prevention. NX, PIE/ASLR, and RELRO properties are verified, but this release does not include shellcode, ret2libc, ROP, or a GOT-overwrite test. Their presence is not a demonstration that those attack goals were prevented.

The intra-object case deliberately shows a coverage gap: some defenses can miss corruption inside the same enclosing object. The report records the actual outcome rather than requiring every vulnerable case to be blocked.

## Measurements

Default: 7 benchmark repetitions, 200,000 operations per process, 3 oversized-input trials, seed 42. All profiles use O2. ASan/UBSan has a separate diagnostic profile and is excluded from benign overhead comparisons.

    python3 -m bomlab evaluate --cc gcc --repeats 9 --iterations 1000000 --trials 5 --seed 42

Each internal operation updates a volatile counter to prevent loop-invariant call hoisting, and the runner verifies the final count and checksum. Runtime is end-to-end wall time including process launch and GNU time; it is not isolated instruction cost. RSS is the maximum reported peak across repetitions, not the amount allocated by one buffer. Zero/unavailable RSS measurements remain unavailable. Shared CI machines produce noisy performance data: use a quiet VM for final academic measurements. Do not copy literature overhead figures as this project's results.

See [methodology](docs/methodology.md) for attribution, limitations, and evaluation rules.

## Running on your laptop

Keep the project, VM disk, downloads, and experiment outputs on D:. See [D-drive setup](docs/setup-d-drive.md). A native Windows shell cannot run the Linux experiment engine. Docker is not required.

## GitHub evidence

Open the repository's Actions tab, select a completed Evaluate mitigation lab run, and download mitigation-evidence-gcc and mitigation-evidence-clang. Unzip each artifact and open its report.html. Artifacts are retained for 14 days; rerun the workflow by updating the pull request or pushing to main or run locally to preserve new evidence.

The CI includes no repository secrets, has read-only contents permission, and does not retain Git credentials in the checkout. Tests run as an unprivileged account, with bounded execution and core dumps disabled. This harness is not a general-purpose sandbox for arbitrary untrusted programs.

## Scope still planned

- Fuzzing and crash deduplication.
- Optional CFI experiments after toolchain checks.
- Optional hardware shadow-stack experiments after CPU/kernel/userspace checks.
- Additional defined attack goals if required for the final rubric.
- Final measurements from a documented, quiet local VM.

See [implementation status](docs/status.md) and [references](docs/references.md).
