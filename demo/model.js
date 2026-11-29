/* Educational model only. This does not execute C or predict a compiler's layout. */
(function (root) {
  'use strict';
  const profiles = {
    baseline: {name: 'Unprotected', stage: 'Observe corruption', description: 'The unchecked copy continues past the buffer. Real C behavior is undefined.'},
    fixed: {name: 'Bounds validation', stage: 'Before the copy', description: 'Reject input when strlen(input) >= 32. The terminator also needs one byte.'},
    stack: {name: 'Stack protector', stage: 'Before function return', description: 'A changed canary triggers termination. The write has already happened; selected stack layouts are covered.'},
    fortify: {name: 'FORTIFY', stage: 'Checked library call', description: 'This model assumes a known 32-byte destination for stack/heap, or a known 48-byte enclosing struct. Actual coverage depends on compiler and object-size analysis.'},
    asan: {name: 'AddressSanitizer', stage: 'Instrumented memory access', description: 'The model stops at the allocation redzone for stack/heap. An intra-object overwrite can stay inside the enclosing allocation.'},
    hardened: {name: 'Layered hardening', stage: 'Multiple layers', description: 'Models FORTIFY and stack checks together. NX, PIE/ASLR and RELRO do not enforce this copy’s buffer bounds.'}
  };
  const cases = {stack: 'Stack buffer', heap: 'Heap buffer', intra: 'Adjacent struct data'};
  function validate(input, kind, profile) {
    if (typeof input !== 'string' || !/^[\x20-\x7e]{0,96}$/.test(input)) throw Error('Use 0–96 printable ASCII characters.');
    if (!Object.hasOwn(cases, kind) || !Object.hasOwn(profiles, profile)) throw Error('Unknown scenario.');
  }
  function simulate(input, kind, profile, requestedSteps = input.length + 1) {
    validate(input, kind, profile);
    if (!Number.isInteger(requestedSteps) || requestedSteps < 0) throw Error('Invalid step count.');
    const total = input.length + 1;
    let steps = Math.min(requestedSteps, total);
    const memory = Array.from({length: kind === 'stack' ? 56 : 48}, (_, i) => ({
      index: i, region: i < 32 ? 'buffer' : kind === 'stack' ? (i < 40 ? 'canary' : i < 48 ? 'frame' : 'return') : 'neighbor',
      initial: i < 32 ? '·' : kind === 'stack' && i < 40 ? 'C' : kind === 'intra' ? 'M' : '·', written: false
    }));
    memory.forEach(cell => {cell.value = cell.initial;});
    let status = 'ready', title = 'Ready to copy', detail = 'The 32-byte buffer holds at most 31 characters plus a NUL terminator.';
    let written = 0, stopped = false;
    const bound = kind === 'intra' ? 48 : 32;
    const fortified = profile === 'fortify' || profile === 'hardened';
    if (steps > 0 && ((profile === 'fixed' && total > 32) || (fortified && total > bound))) {
      stopped = true; status = 'rejected'; title = profile === 'fixed' ? 'Input rejected before copying' : 'Checked copy stops before writing';
      detail = profile === 'fixed' ? 'strlen(input) >= 32. No destination bytes were changed.' : 'Illustration assumes the compiler knows the destination size. This is not a guarantee for every copy.';
    } else {
      for (let i = 0; i < steps; i++) {
        if (profile === 'asan' && i >= bound) {
          stopped = true; status = 'detected'; title = 'Invalid write detected'; detail = 'Illustrated ASan redzone check stops this access. A real sanitizer report requires running the instrumented binary.'; break;
        }
        if (memory[i]) {memory[i].value = i === input.length ? 'NUL' : input[i]; memory[i].written = true;}
        written++;
      }
      if (!stopped && steps > 0) {
        const overflow = written > 32;
        const finished = steps === total;
        if (finished && profile === 'stack' && kind === 'stack' && overflow) {
          status = 'detected'; title = 'Canary mismatch at function return'; detail = 'Corruption happened first. The illustrated stack check terminates before the return instruction.';
        } else if (overflow) {
          status = 'corrupted'; title = kind === 'intra' ? 'Adjacent marker overwritten' : 'Buffer boundary crossed';
          detail = kind === 'intra' ? 'The write reaches another member of the same object. This illustrates a coverage gap; real outcomes must be measured.' : 'An out-of-bounds write occurred. A crash or code execution cannot be inferred from this picture.';
          if (profile === 'stack' && kind === 'stack') detail = 'The canary has been changed. The check runs before return, after the copy finishes.';
        } else {
          status = finished ? 'normal' : 'copying'; title = finished ? 'Copy fits in the buffer' : 'Copying one byte at a time';
          detail = finished ? `${input.length} input bytes + 1 NUL byte fit within 32 bytes.` : `Next destination offset: ${written}. The terminator is included in the copy.`;
        }
      }
    }
    return {memory, status, title, detail, written, total, steps, done: stopped || steps === total, overflow: Math.max(0, written - 32)};
  }
  const api = {profiles, cases, simulate};
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.BOMModel = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
