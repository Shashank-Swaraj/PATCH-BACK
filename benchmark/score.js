/**
 * Scores the benchmark corpus. Pure JavaScript, so the web playground can run
 * it in the browser too.
 */
import { analyzeSource } from '../src/analyze.js';
import { parseConfig } from '../src/config.js';
import { STARTER_CONFIG } from '../src/templates.js';
import { corpus } from './corpus.js';

export function runBenchmark(cases = corpus) {
  const config = parseConfig(STARTER_CONFIG);
  const byId = new Map(config.invariants.map((inv) => [inv.id, inv]));

  const rows = cases.map((testCase) => {
    const invariant = byId.get(testCase.invariant);
    if (!invariant) throw new Error(`${testCase.id}: unknown invariant ${testCase.invariant}`);
    const result = analyzeSource(testCase.code, { invariants: [invariant] }, { filename: testCase.filename ?? 'case.js' });
    if (result.errors.length) throw new Error(`${testCase.id}: ${result.errors[0].message}`);
    const flagged = result.findings.length > 0;
    const vulnerable = testCase.truth === 'vulnerable';
    const outcome = flagged ? (vulnerable ? 'TP' : 'FP') : vulnerable ? 'FN' : 'TN';
    return { ...testCase, flagged, outcome, durationMs: result.durationMs };
  });

  const count = (outcome) => rows.filter((r) => r.outcome === outcome).length;
  const tp = count('TP');
  const fp = count('FP');
  const tn = count('TN');
  const fn = count('FN');
  const durations = rows.map((r) => r.durationMs).sort((a, b) => a - b);
  return {
    rows,
    metrics: {
      cases: rows.length,
      vulnerable: tp + fn,
      safe: tn + fp,
      tp,
      fp,
      tn,
      fn,
      precision: ratio(tp, tp + fp),
      recall: ratio(tp, tp + fn),
      falsePositiveRate: ratio(fp, fp + tn),
      accuracy: ratio(tp + tn, rows.length),
      medianMs: durations[Math.floor(durations.length / 2)],
      maxMs: durations.at(-1),
    },
  };
}

function ratio(a, b) {
  return b === 0 ? 0 : a / b;
}
