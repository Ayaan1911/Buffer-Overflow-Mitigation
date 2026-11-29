'use strict';
const $ = id => document.getElementById(id);
const {profiles, simulate} = BOMModel;
let steps = 0, imported = null;
const defenses = [
  ['Bounds validation','write','Reject oversized input before it reaches the copy.','Reserve one byte for NUL. Correct validation removes this overflow path; bounded-looking APIs still need correct sizes.'],
  ['Static analysis','write','Find suspicious code paths before running the program.','Warnings and static analysis support review. They do not prove that every path is memory-safe.'],
  ['Stack protector','build','Insert a canary and check it before returning from selected functions.','Detects selected stack corruption. It does not provide heap protection or general bounds checking.'],
  ['FORTIFY','build','Add checked library operations when object sizes can be determined.','Coverage depends on optimization, compiler, libc and destination-size knowledge. An enclosing-object check can miss a subobject overwrite.'],
  ['PIE + ASLR','run','Allow executable relocation and vary address layouts between processes.','PIE is a build property; ASLR is an OS feature. Neither stops the overflowing copy. Address variation is not proof of attack prevention.'],
  ['Full RELRO','build','Make relocation-related regions read-only after relocation.','Protects selected regions such as the GOT with immediate binding. It does not protect arbitrary application pointers.'],
  ['NX / DEP','run','Prevent instruction execution from non-executable memory pages.','Does not stop memory writes or code-reuse attacks. The existing runner verifies NX properties; it does not execute a payload.'],
  ['ASan + UBSan','test','Instrument test builds to report memory-access errors and selected undefined behavior.','Diagnostic builds have different overhead and coverage. ASan can miss corruption between members inside the same allocated object.'],
  ['Fuzzing + crash triage','test','Generate varied inputs and investigate reproducible failures.','Concept explained here; automated fuzzing is not implemented in the existing runner. A crash is an observation, not a successful mitigation verdict.'],
  ['CFI','build','Check selected control transfers against an allowed policy.','Optional extension. Supported toolchain, build configuration and a defined test are required. Data-only corruption can remain.'],
  ['Hardware shadow stack','run','Keep a protected record of return addresses.','Optional extension dependent on CPU, OS and toolchain support. A compiler option alone does not prove runtime enforcement.'],
  ['Fail safely + log','run','Terminate after a detected violation and preserve useful diagnostics.','Termination must be attributed using evidence. An unexplained crash is recorded as unclassified.']
];
const scenes = [
  ['Start with valid input','A 32-byte buffer can hold 31 characters and a terminating NUL. Run the normal input, then try the boundary preset.', 'stack','baseline','hello'],
  ['Cross the boundary','Run 40 input bytes. Point out the bytes after offset 31. The picture illustrates corruption; it cannot prove code execution.', 'stack','baseline','A'.repeat(40)],
  ['Show detection after corruption','Choose the canary defense. Step through offset 32, then finish the copy. Explain why detection happens before return, after the write.', 'stack','stack','A'.repeat(40)],
  ['Fix the cause','Use the same oversized input with bounds validation. No bytes are copied. Normal input continues to work.', 'stack','fixed','A'.repeat(40)],
  ['Explain a coverage gap','Show an adjacent struct member under ASan. The write can remain inside the enclosing object. Compare this with a heap allocation redzone.', 'intra','asan','A'.repeat(40)],
  ['Connect the layers to evidence','Explain NX, PIE/ASLR, RELRO and the optional control-flow protections. Open experiment evidence if a real run is available; discuss measured costs and limitations.', null,null,null]
];
for (const [value, profile] of Object.entries(profiles)) $('profile').add(new Option(profile.name, value));
function renderLab() {
  const input = $('payload').value, kind = $('scenario').value, profile = $('profile').value;
  $('profile-description').textContent = profiles[profile].description;
  $('input-count').textContent = `${input.length} / 96 bytes`;
  $('code-label').textContent = profile === 'fixed' ? 'CORRECTED COPY' : 'UNCHECKED COPY';
  const allocation = kind === 'heap' ? 'char *buffer = calloc(32, 1);' : kind === 'intra' ? 'struct { char buffer[32];\n         char marker[16]; } sample;' : 'char buffer[32] = {0};';
  const dest = kind === 'intra' ? 'sample.buffer' : 'buffer';
  $('source-code').textContent = allocation + '\n' + (profile === 'fixed' ? 'if (strlen(input) >= 32) {\n    /* reject input, exit with status 2 */\n}\n' : '') + `strcpy(${dest}, input);`;
  $('layout-caption').textContent = kind === 'stack' ? 'Simplified stack layout: buffer, canary, saved frame, return address. Slots are illustrative; the real baseline has no canary.' : kind === 'heap' ? 'Illustrative allocation: 32-byte buffer followed by a neighboring region. Real allocator layout varies.' : 'A 48-byte struct: a 32-byte buffer next to a 16-byte marker. Crossing the member boundary still corrupts data.';
  let result;
  try {result = simulate(input, kind, profile, steps); $('input-error').textContent = '';}
  catch (error) {
    $('input-error').textContent = error.message;
    $('run').disabled = $('step').disabled = true;
    $('memory').replaceChildren(); $('step-count').textContent = 'INVALID INPUT';
    $('outcome').dataset.status = 'rejected'; $('outcome-status').textContent = 'INPUT ERROR';
    $('outcome-title').textContent = 'Choose printable ASCII input'; $('outcome-detail').textContent = error.message; return;
  }
  $('run').disabled = result.done; $('step').disabled = result.done;
  $('step-count').textContent = `${result.written} / ${result.total} BYTES WRITTEN`;
  const groups = kind === 'stack' ? [['Buffer',0,32],['Canary slot (when enabled)',32,40],['Saved frame',40,48],['Return address',48,56]] : [['Buffer',0,32],[kind === 'heap' ? 'Neighbor / ASan redzone in diagnostic model' : 'Adjacent marker',32,48]];
  $('memory').replaceChildren();
  for (const [name,start,end] of groups) {
    const row = document.createElement('div'); row.className = 'memory-row';
    const label = document.createElement('div'); label.className = 'region-label';
    label.textContent = `${name} · offsets ${start}–${end - 1}`; row.append(label);
    const bytes = document.createElement('div'); bytes.className = 'bytes';
    for (const cell of result.memory.slice(start,end)) {
      const element = document.createElement('div');
      element.className = 'byte' + (cell.index >= 32 ? ' neighbor' : '') + (cell.written ? ' written' : '') + (cell.written && cell.index >= 32 ? ' overflow' : '');
      element.title = `Offset ${cell.index}: ${cell.written ? 'written ' : 'initial '}${cell.value}`;
      const index = document.createElement('small'); index.textContent = cell.index.toString().padStart(2,'0');
      const value = document.createElement('span'); value.textContent = cell.value === ' ' ? 'SP' : cell.value;
      element.append(index,value); bytes.append(element);
    }
    row.append(bytes); $('memory').append(row);
  }
  $('outcome').dataset.status = result.status;
  $('outcome-status').textContent = `SIMULATED / ${result.status.toUpperCase()}`;
  $('outcome-title').textContent = result.title;
  $('outcome-detail').textContent = result.detail + (result.written > result.memory.length ? ` ${result.written - result.memory.length} copied bytes extend beyond the displayed layout.` : '');
}
function resetLab() {steps = 0; renderLab();}
$('run').addEventListener('click', () => {steps = $('payload').value.length + 1; renderLab();});
$('step').addEventListener('click', () => {steps++; renderLab();});
$('reset').addEventListener('click', resetLab);
['payload','scenario','profile'].forEach(id => $(id).addEventListener(id === 'payload' ? 'input' : 'change', resetLab));
document.querySelectorAll('[data-size]').forEach(button => button.addEventListener('click', () => {$('payload').value = +button.dataset.size === 5 ? 'hello' : 'A'.repeat(+button.dataset.size); resetLab();}));
function navigate() {
  let id = location.hash.slice(1) || 'lab';
  if (!['lab','defenses','evidence','present'].includes(id)) id = 'lab';
  document.querySelectorAll('.page').forEach(page => {page.hidden = page.id !== id;});
  document.querySelectorAll('[data-page]').forEach(link => {if(link.dataset.page === id) link.setAttribute('aria-current','page'); else link.removeAttribute('aria-current');});
}
window.addEventListener('hashchange', navigate);
function renderDefenses(stage) {
  $('defense-cards').replaceChildren();
  for (const [name, group, purpose, limit] of defenses.filter(d => stage === 'all' || d[1] === stage)) {
    const card = document.createElement('article'); card.className = 'defense-card';
    const tag = document.createElement('span'); tag.className = 'tag'; tag.textContent = group;
    const title = document.createElement('h2'); title.textContent = name;
    const description = document.createElement('p'); description.textContent = purpose;
    const detail = document.createElement('details'); const summary = document.createElement('summary'); summary.textContent = 'Coverage and limitations';
    const text = document.createElement('p'); text.textContent = limit; detail.append(summary,text); card.append(tag,title,description,detail); $('defense-cards').append(card);
  }
}
document.querySelectorAll('[data-stage]').forEach(button => button.addEventListener('click', () => {
  document.querySelectorAll('[data-stage]').forEach(b => {b.classList.toggle('selected',b === button); b.setAttribute('aria-pressed',String(b === button));}); renderDefenses(button.dataset.stage);
}));
scenes.forEach(([title,description,kind,profile,input]) => {
  const row = document.createElement('article'); row.className = 'scene';
  const content = document.createElement('div'); const heading = document.createElement('h2'); heading.textContent = title;
  const text = document.createElement('p'); text.textContent = description; content.append(heading,text);
  const button = document.createElement('button'); button.textContent = kind ? 'Open scene' : 'Open defense layers';
  button.addEventListener('click', () => {
    if (kind) {$('scenario').value = kind; $('profile').value = profile; $('payload').value = input; resetLab();}
    location.hash = kind ? 'lab' : 'defenses'; window.scrollTo({top:0,behavior:'instant'});
  }); row.append(content,button); $('walkthrough').append(row);
});
function addRow(target, values) {
  const tr = document.createElement('tr');
  values.forEach(value => {const td = document.createElement('td'); td.textContent = value === null || value === undefined ? 'unavailable' : String(value); tr.append(td);}); $(target).append(tr);
}
function format(value, digits = 3) {return value === null || value === undefined ? 'unavailable' : value.toFixed(digits);}
function renderEvidence() {
  const filter = $('evidence-filter').value;
  const rows = imported.security.filter(r => filter === '*' || r.profile === filter);
  $('trial-rows').replaceChildren();
  rows.slice(0,300).forEach(r => addRow('trial-rows',[r.case,r.variant,r.profile,r.input,r.trial,r.classification,r.returncode]));
  $('trial-summary').textContent = `${rows.length} observations match. Showing ${Math.min(300,rows.length)}; the original file contains all rows.`;
  $('benchmark-rows').replaceChildren();
  const benches = imported.benchmarks.rows.filter(r => filter === '*' || r.profile === filter);
  benches.slice(0,300).forEach(r => addRow('benchmark-rows',[`${r.case} / ${r.variant}`,r.profile,format(r.median_seconds*1000),format(r.mad_seconds*1000),format(r.runtime_overhead_pct,2),r.peak_rss_kib]));
  if (!benches.length) addRow('benchmark-rows',['No benchmark rows for this selection.']);
}
function clearEvidence() {
  imported = null; $('evidence-content').hidden = true; $('clear-evidence').hidden = true;
  $('trial-rows').replaceChildren(); $('benchmark-rows').replaceChildren(); $('provenance').textContent = '';
  $('import-status').textContent = 'No measured results loaded. The memory lab is a simulation.';
}
let importGeneration = 0;
$('clear-evidence').addEventListener('click', () => {importGeneration++; clearEvidence(); $('results-file').value = '';});
$('results-file').addEventListener('change', async event => {
  const generation = ++importGeneration, file = event.target.files[0]; clearEvidence(); if (!file) return;
  try {
    if (file.size > 10 * 1024 * 1024) throw Error('Choose a JSON file no larger than 10 MB.');
    const data = BOMEvidence.validateResults(JSON.parse(await file.text()));
    if (generation !== importGeneration) return;
    imported = data;
    const env = imported.environment;
    $('provenance').textContent = `File: ${file.name}\nCompiler: ${env.compiler}\nRecorded UTC: ${env.recorded_utc}\nCommit: ${typeof env.git_commit === 'string' ? env.git_commit : 'unavailable'}\nPlatform: ${typeof env.platform === 'string' ? env.platform : 'unavailable'}`;
    $('validation-status').textContent = imported.status === 'complete' && !imported.validation_errors.length ? 'The imported file reports completed validation. File authenticity has not been independently verified by this page.' : `Run reports ${imported.status}. Validation findings: ${imported.validation_errors.join('; ') || 'none listed'}. Treat these results as incomplete or failed.`;
    $('evidence-filter').replaceChildren(new Option('All profiles','*'));
    [...new Set([...imported.security,...imported.benchmarks.rows].map(r => r.profile))].sort().forEach(p => $('evidence-filter').add(new Option(p,p)));
    $('evidence-content').hidden = false; $('clear-evidence').hidden = false;
    $('import-status').textContent = `Loaded ${imported.security.length} recorded trial observations. Source: imported file.`;
    renderEvidence();
  } catch (error) {if (generation === importGeneration) {$('import-status').textContent = `Import failed: ${error.message}`; $('results-file').value = '';}}
});
$('evidence-filter').addEventListener('change', () => {if (imported) renderEvidence();});
$('fullscreen').hidden = !document.documentElement.requestFullscreen;
$('fullscreen').addEventListener('click', async () => {try {if (document.fullscreenElement) await document.exitFullscreen(); else await document.documentElement.requestFullscreen();} catch {$('fullscreen').textContent = 'Use browser full screen';}});
document.addEventListener('fullscreenchange', () => {$('fullscreen').textContent = document.fullscreenElement ? 'Exit full screen' : 'Full screen';});
renderLab(); renderDefenses('all'); navigate();
