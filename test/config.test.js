import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ConfigError, normalizeConfig, parseCallPattern, parseConfig } from '../src/config.js';
import { STARTER_CONFIG } from '../src/templates.js';

const sink = { call: '*.sendFile' };
const guard = { check: ['startsWith'] };
const one = (inv) => normalizeConfig({ invariants: [{ id: 'X-1', sink, guard, ...inv }] });

test('the starter config is valid', () => {
  const config = parseConfig(STARTER_CONFIG);
  assert.equal(config.invariants.length, 4);
  assert.deepEqual(
    config.invariants.map((inv) => inv.sink.kind),
    ['call', 'call', 'assign', 'compare'],
  );
});

test('fills defaults', () => {
  const inv = one({}).invariants[0];
  assert.equal(inv.severity, 'high');
  assert.equal(inv.title, 'X-1');
  assert.deepEqual(inv.sink.args, [0]);
  assert.deepEqual(inv.files, []);
});

test('parses JSON configs by extension', () => {
  const config = parseConfig(JSON.stringify({ invariants: [{ id: 'A', sink, guard }] }), { filename: 'p.json' });
  assert.equal(config.invariants[0].id, 'A');
});

test('rejects invalid configs with a clear message', () => {
  const cases = [
    [() => normalizeConfig(null), /expected a mapping/],
    [() => normalizeConfig({ invariants: [] }), /non-empty list/],
    [() => normalizeConfig({ invariants: [{ sink, guard }], extra: 1 }), /unknown top-level key "extra"/],
    [() => normalizeConfig({ version: 2, invariants: [{ id: 'A', sink, guard }] }), /unsupported version/],
    [() => one({ id: 'bad id' }), /"id" is required/],
    [() => normalizeConfig({ invariants: [{ id: 'A', sink, guard }, { id: 'A', sink, guard }] }), /duplicate id "A"/],
    [() => one({ cwe: '22' }), /CWE-22/],
    [() => one({ severity: 'urgent' }), /"severity" must be one of/],
    [() => one({ sink: {} }), /exactly one of/],
    [() => one({ sink: { call: '*.sendFile', compare: 'x' } }), /exactly one of/],
    [() => one({ sink: { call: 'not a pattern' } }), /invalid call pattern/],
    [() => one({ sink: { call: '*.sendFile', args: [-1] } }), /argument positions/],
    [() => one({ sink: { assign: 'anything' } }), /only "dynamic-key"/],
    [() => one({ sink: { compare: '(' } }), /not a valid regular expression/],
    [() => one({ guard: {} }), /needs "guard.check" or "guard.sanitize"/],
    [() => one({ guard: { check: ['ok'], keyCheck: ['__proto__'] } }), /only applies to "assign"/],
    [() => one({ sink: { assign: 'dynamic-key' }, guard: { sanitize: ['x'] } }), /needs "guard.keyCheck" or "guard.check"/],
    [() => one({ guard: { check: ['not-a-name'] } }), /not a function or method name/],
    [() => one({ guard: { check: ['ok'], typo: 1 } }), /unknown guard key "typo"/],
    [() => one({ sinks: {} }), /unknown key "sinks"/],
    [() => parseConfig('invariants: [unclosed'), ConfigError],
  ];
  for (const [fn, expected] of cases) assert.throws(fn, expected);
});

test('call patterns', () => {
  assert.deepEqual(parseCallPattern('*.sendFile'), { kind: 'method', name: 'sendFile', text: '*.sendFile' });
  assert.deepEqual(parseCallPattern('eval'), { kind: 'global', name: 'eval', text: 'eval' });
  assert.deepEqual(parseCallPattern('child_process.exec'), {
    kind: 'qualified',
    object: 'child_process',
    name: 'exec',
    text: 'child_process.exec',
  });
  assert.equal(parseCallPattern('fs/promises.readFile').object, 'fs/promises');
});

test('compare sinks need no guard', () => {
  const config = normalizeConfig({ invariants: [{ id: 'T', sink: { compare: 'token' } }] });
  assert.equal(config.invariants[0].guard.use, null);
});
