#!/usr/bin/env node
/**
 * Runs the benchmark corpus and reports precision, recall and timing.
 *
 *   node benchmark/run.js              table for the terminal
 *   node benchmark/run.js --markdown   table for docs/benchmark.md
 *   node benchmark/run.js --json       raw results
 */
import { fileURLToPath } from 'node:url';
import { runBenchmark } from './score.js';

export { runBenchmark };

const pct = (x) => `${(x * 100).toFixed(1)}%`;

function printText({ rows, metrics }) {
  const lines = ['PATCHBACK benchmark', ''];
  for (const r of rows) {
    const mark = r.outcome === 'TP' || r.outcome === 'TN' ? 'ok  ' : 'MISS';
    lines.push(`${mark} ${r.outcome}  ${r.id.padEnd(10)} ${r.title}${r.limitation ? '  (known limitation)' : ''}`);
  }
  lines.push(
    '',
    `Cases: ${metrics.cases} (${metrics.vulnerable} vulnerable, ${metrics.safe} safe)`,
    `Precision: ${pct(metrics.precision)}   Recall: ${pct(metrics.recall)}   False-positive rate: ${pct(metrics.falsePositiveRate)}`,
    `TP ${metrics.tp}  FP ${metrics.fp}  TN ${metrics.tn}  FN ${metrics.fn}`,
    `Time per case: median ${metrics.medianMs} ms, max ${metrics.maxMs} ms (includes parsing)`,
  );
  return lines.join('\n');
}

function printMarkdown({ rows, metrics }) {
  const lines = [
    '| Metric | Value |',
    '| --- | --- |',
    `| Cases | ${metrics.cases} (${metrics.vulnerable} vulnerable, ${metrics.safe} safe) |`,
    `| Precision | ${pct(metrics.precision)} |`,
    `| Recall | ${pct(metrics.recall)} |`,
    `| False-positive rate | ${pct(metrics.falsePositiveRate)} |`,
    `| TP / FP / TN / FN | ${metrics.tp} / ${metrics.fp} / ${metrics.tn} / ${metrics.fn} |`,
    '',
    '| Case | Invariant | Scenario | Truth | Result |',
    '| --- | --- | --- | --- | --- |',
  ];
  for (const r of rows) {
    const result = { TP: 'caught', TN: 'passed', FP: '**false alarm**', FN: '**missed**' }[r.outcome];
    lines.push(`| ${r.id} | ${r.invariant} | ${r.title} | ${r.truth} | ${result} |`);
  }
  return lines.join('\n');
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const results = runBenchmark();
  const args = process.argv.slice(2);
  if (args.includes('--json')) console.log(JSON.stringify(results, null, 2));
  else if (args.includes('--markdown')) console.log(printMarkdown(results));
  else console.log(printText(results));
}
