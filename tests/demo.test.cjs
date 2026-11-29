const {test} = require('node:test');
const assert = require('node:assert/strict');
const {simulate} = require('../demo/model.js');
const {validateResults} = require('../demo/evidence.js');
test('NUL fits at 31 input bytes and overflows at 32', () => {
  assert.equal(simulate('A'.repeat(31),'stack','baseline').status,'normal');
  const overflow = simulate('A'.repeat(32),'stack','baseline');
  assert.equal(overflow.memory[32].value,'NUL'); assert.equal(overflow.overflow,1);
  assert.equal(simulate('','stack','baseline').written,1);
});
test('source validation rejects before any destination write', () => {
  const result = simulate('A'.repeat(40),'stack','fixed');
  assert.equal(result.status,'rejected'); assert.equal(result.written,0);
  assert.ok(result.memory.every(cell => !cell.written));
});
test('canary detects at return rather than before the write', () => {
  assert.equal(simulate('A'.repeat(40),'stack','stack',33).status,'corrupted');
  assert.equal(simulate('A'.repeat(40),'stack','stack').status,'detected');
  assert.equal(simulate('A'.repeat(40),'heap','stack').status,'corrupted');
});
test('ASan model catches allocation overflow but exposes intra-object gap', () => {
  const heap = simulate('A'.repeat(40),'heap','asan');
  assert.equal(heap.status,'detected'); assert.equal(heap.written,32);
  assert.equal(heap.memory[32].written,false);
  assert.equal(simulate('A'.repeat(40),'intra','asan').status,'corrupted');
});
test('FORTIFY model uses the stated enclosing object bound', () => {
  assert.equal(simulate('A'.repeat(40),'stack','fortify').written,0);
  assert.equal(simulate('A'.repeat(40),'intra','fortify').status,'corrupted');
  assert.equal(simulate('A'.repeat(48),'intra','fortify').written,0);
});
test('steps reset cleanly, include terminator, and reject unsupported input', () => {
  assert.equal(simulate('hello','stack','baseline',0).status,'ready');
  assert.equal(simulate('hello','stack','baseline',5).done,false);
  assert.equal(simulate('hello','stack','baseline',6).done,true);
  for (const input of ['é','a\0b','a\nb','A'.repeat(97)]) assert.throws(() => simulate(input,'stack','baseline'));
  assert.throws(() => simulate('a','other','baseline'));
});
const fixture = () => ({schema_version:1,status:'complete',environment:{compiler:'gcc',recorded_utc:'2026-11-30'},security:[{case:'stack_copy',variant:'vulnerable',profile:'asan',classification:'detected_asan',input:'overflow_40',trial:0,returncode:-6}],benchmarks:{rows:[{case:'stack_copy',variant:'fixed',profile:'baseline',median_seconds:.01,mad_seconds:.001,runtime_overhead_pct:null,peak_rss_kib:null}]},validation_errors:[]});
test('imports runner results including unavailable measurements and failed validation', () => {
  assert.equal(validateResults(fixture()).security.length,1);
  const result = fixture(); result.status = 'failed'; result.validation_errors = ['example finding']; assert.equal(validateResults(result).status,'failed');
});
test('rejects stale, malformed, and nonfinite measurement data', () => {
  assert.throws(() => validateResults({status:'running'}));
  const bad = fixture(); bad.benchmarks.rows[0].median_seconds = Infinity; assert.throws(() => validateResults(bad));
  const unknown = fixture(); unknown.security[0].classification = 'universally_safe'; assert.throws(() => validateResults(unknown));
});
