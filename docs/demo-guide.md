# Teacher demonstration

This is a small teaching demo for the Buffer Overflow Mitigation presentation.

## Open on Windows

Download the repository ZIP from GitHub, extract it on D:, and double-click
`demo/Open-Demo.cmd` (or open `demo/index.html` in Edge, Chrome, or Firefox).
Keep all five HTML/JS/CSS files in the demo folder together. No server, network,
Python, compiler, VM, Docker, npm installation, or account is needed for this page.

The source and demo are small. Do not install a Linux environment just to show
the visualization. The separate Linux runner is only needed for actual C results.

## Five-minute presentation

Open **Teacher walkthrough** for prepared scenes:

1. Normal input: `hello` fits in 32 bytes including NUL. The 31-byte preset fits too.
2. Oversized input: 40 characters plus NUL exceed the buffer. Run or step through the copy.
3. Stack protector: show corruption first, then detection before function return.
4. Bounds validation: show that the same oversized input is rejected before copying.
5. Coverage gap: compare ASan on a heap buffer with an overwrite inside one struct.
6. Defense layers: explain NX, PIE/ASLR, RELRO, diagnostics, fuzzing and optional CFI/shadow stacks.

Use **Reset** to clear an example, or choose another preset/defense. Editing any
configuration resets the byte counter. The full-screen button is optional.

## Real experiment evidence (optional)

The memory lab is a JavaScript educational model, not execution of C or a claim
that your machine enforced a mitigation. Layouts and outcomes are illustrative.
FORTIFY assumes known object bounds; actual compiler behavior can differ.
The stack view includes a conceptual canary slot even when the profile does not
enable a canary. It is not the baseline binary's actual stack layout.

To show recorded measurements, download a completed mitigation-evidence artifact
from GitHub Actions or run `python3 -m bomlab evaluate --cc gcc` on the documented
Linux environment. Load its `results.json` through **Experiment evidence**.

The importer checks schema and field types, displays the file's compiler/time/
commit and validation status, and shows recorded trials and benchmark rows.
The page does not independently authenticate the file. Failed runs remain marked
as failed; unavailable measurements remain unavailable. At most 300 trial and
300 benchmark rows are displayed per filter; the original JSON retains all rows.
Files remain in memory in that tab and are cleared on reload or with Clear.

Do not present simulated outcomes, published literature overhead, or address
variation as project measurements or proof of universal attack prevention.

## Scope of this demo

Implemented: interactive memory model, byte stepping, input presets, defense
comparison, guided scenes, responsive offline UI, and real-results import.

Explained only: fuzzing, static analysis workflow, CFI and hardware shadow stack.
SoftBound is literature context. No shellcode, ROP or ret2libc execution is included.

Optional developer verification, using an existing Node.js installation:

    node --test tests/demo.test.cjs

The original Linux runner and C cases remain available separately. Native Linux
experiments are not required for the conceptual teacher demonstration.
