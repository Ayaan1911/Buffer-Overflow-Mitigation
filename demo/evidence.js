(function (root) {
  'use strict';
  function validateResults(data) {
    const fail = () => {throw Error('Expected a completed or failed bomlab schema-version-1 results.json file with valid trial and benchmark rows.');};
    const text = value => typeof value === 'string' && value.length <= 65536;
    const number = value => typeof value === 'number' && Number.isFinite(value);
    const optionalNumber = value => value === null || number(value);
    const statuses = ['normal','input_rejected','detected_asan','detected_ubsan','detected_stack_protector','detected_fortify','goal_reached','crash_unclassified','no_observed_violation','timeout','regression_failure','unsupported','verification_failed'];
    if (!data || data.schema_version !== 1 || !['complete','failed'].includes(data.status) ||
        !data.environment || typeof data.environment !== 'object' || Array.isArray(data.environment) ||
        !text(data.environment.compiler) || !text(data.environment.recorded_utc) ||
        !Array.isArray(data.security) || data.security.length > 20000 ||
        !Array.isArray(data.benchmarks?.rows) || data.benchmarks.rows.length > 2000 ||
        !Array.isArray(data.validation_errors) || !data.validation_errors.every(text)) fail();
    for (const row of data.security) {
      if (!row || !['case','variant','profile','classification'].every(key => text(row[key])) ||
          !statuses.includes(row.classification) || (row.input !== undefined && !text(row.input)) ||
          (row.trial !== undefined && !Number.isInteger(row.trial)) ||
          (row.returncode !== undefined && row.returncode !== null && !Number.isInteger(row.returncode))) fail();
    }
    for (const row of data.benchmarks.rows) {
      if (!row || !['case','variant','profile'].every(key => text(row[key])) ||
          !number(row.median_seconds) || row.median_seconds < 0 || !number(row.mad_seconds) || row.mad_seconds < 0 ||
          !optionalNumber(row.runtime_overhead_pct) || !optionalNumber(row.peak_rss_kib) ||
          (row.peak_rss_kib !== null && row.peak_rss_kib < 0)) fail();
    }
    return data;
  }
  if (typeof module !== 'undefined' && module.exports) module.exports = {validateResults};
  else root.BOMEvidence = {validateResults};
})(typeof globalThis !== 'undefined' ? globalThis : this);
