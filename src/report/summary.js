import { VERSION } from '../version.js';

/**
 * Combine per-file results into one report that every output format reads.
 *
 * @param {object[]} files Results from analyzeSource, each with an optional
 *   `statuses` array (check mode) giving "new" or "existing" per finding.
 * @param {object} options
 * @param {object} options.config Normalized config.
 * @param {'scan'|'check'} [options.mode]
 * @param {boolean} [options.strict] In check mode, existing findings also fail.
 * @param {string} [options.base] Base revision in check mode.
 * @param {string[]} [options.notices] Informational messages.
 */
export function summarize(files, { config, mode = 'scan', strict = false, base = null, notices = [] } = {}) {
  const findings = [];
  const errors = [];
  let sinksChecked = 0;
  let durationMs = 0;

  for (const file of files) {
    sinksChecked += file.sinksChecked;
    durationMs += file.durationMs;
    file.findings.forEach((finding, index) => {
      const status = mode === 'check' ? (file.statuses?.[index] ?? 'new') : 'new';
      findings.push({ ...finding, file: file.file, status, blocking: mode === 'scan' || strict || status === 'new' });
    });
    for (const error of file.errors) errors.push({ ...error, file: file.file });
  }

  const blocking = findings.filter((f) => f.blocking).length;
  return {
    tool: { name: 'PATCHBACK', version: VERSION },
    mode,
    base,
    strict,
    invariants: config.invariants.map(({ id, title, cwe, severity, origin }) => ({ id, title, cwe, severity, origin })),
    findings,
    errors,
    notices,
    stats: {
      files: files.length,
      sinksChecked,
      durationMs: Math.round(durationMs * 100) / 100,
      findings: findings.length,
      blocking,
      existing: findings.filter((f) => f.status === 'existing').length,
    },
    verdict: blocking > 0 || errors.length > 0 ? 'fail' : 'pass',
  };
}
