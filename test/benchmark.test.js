import { test } from 'node:test';
import assert from 'node:assert/strict';
import { runBenchmark } from '../benchmark/score.js';

const { rows, metrics } = runBenchmark();

test('every corpus case keeps its expected outcome', () => {
  for (const row of rows) {
    // Known limitations are expected to be wrong; when one is fixed, move it out of the limitation set.
    const expected = row.limitation
      ? row.truth === 'vulnerable'
        ? 'FN'
        : 'FP'
      : row.truth === 'vulnerable'
        ? 'TP'
        : 'TN';
    assert.equal(row.outcome, expected, `${row.id}: ${row.title}`);
  }
});

test('the corpus covers each invariant with both outcomes', () => {
  for (const id of ['PB-PATH-001', 'PB-CMD-001', 'PB-PROTO-001', 'PB-TIMING-001']) {
    const cases = rows.filter((r) => r.invariant === id);
    assert.ok(cases.some((r) => r.truth === 'vulnerable'), `${id} has a vulnerable case`);
    assert.ok(cases.some((r) => r.truth === 'safe'), `${id} has a safe case`);
  }
});

test('case ids are unique', () => {
  assert.equal(new Set(rows.map((r) => r.id)).size, rows.length);
});

test('metrics add up', () => {
  assert.equal(metrics.tp + metrics.fp + metrics.tn + metrics.fn, metrics.cases);
  assert.ok(metrics.precision > 0.9 && metrics.recall > 0.8);
});
