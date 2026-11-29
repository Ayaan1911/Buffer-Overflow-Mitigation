# References and implementation guidance

Literature motivates the design; published overhead values are not measurements of this repository.

1. Cowan et al. StackGuard: Automatic Adaptive Detection and Prevention of Buffer-Overflow Attacks. USENIX Security, 1998.
   https://www.usenix.org/conference/7th-usenix-security-symposium/stackguard-automatic-adaptive-detection-and-prevention
2. Shacham et al. On the Effectiveness of Address-Space Randomization. ACM CCS, 2004.
   https://doi.org/10.1145/1030083.1030124
3. Abadi et al. Control-Flow Integrity. ACM CCS, 2005.
   https://doi.org/10.1145/1102120.1102165
4. Nagarakatte et al. SoftBound: Highly Compatible and Complete Spatial Memory Safety for C. ACM PLDI, 2009.
   https://doi.org/10.1145/1542476.1542504
5. Serebryany et al. AddressSanitizer: A Fast Address Sanity Checker. USENIX ATC, 2012.
   https://www.usenix.org/conference/atc12/technical-sessions/presentation/serebryany
6. Szekeres et al. SoK: Eternal War in Memory. IEEE S&P, 2013.
   https://doi.org/10.1109/SP.2013.13

Implementation sources:

- OpenSSF Compiler Options Hardening Guide:
  https://best.openssf.org/Compiler-Hardening-Guides/Compiler-Options-Hardening-Guide-for-C-and-C++.html
- GCC instrumentation:
  https://gcc.gnu.org/onlinedocs/gcc/Instrumentation-Options.html
- Clang AddressSanitizer:
  https://clang.llvm.org/docs/AddressSanitizer.html
- Clang CFI:
  https://clang.llvm.org/docs/ControlFlowIntegrity.html
- Linux shadow stack:
  https://docs.kernel.org/arch/x86/shstk.html

Revised Phase-I scope: stack cases first, selected heap examples next, separate diagnostic builds, explicitly limited coverage, and no pre-claimed measured performance.
