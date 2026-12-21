import { test } from 'node:test';
import assert from 'node:assert/strict';
import { summarize } from '../src/report/summary.js';
import { toText } from '../src/report/text.js';
import { toJson } from '../src/report/json.js';
import { fnv1a, toSarif } from '../src/report/sarif.js';
import { escapeData, escapeProperty, toGithub } from '../src/report/github.js';
import { toMarkdown } from '../src/report/markdown.js';
import { check, starter } from './helpers.js';

function sample({ mode = 'scan', statuses } = {}) {
  const file = check(
    `res.sendFile(req.query.f);\nfunction v(token, expectedToken) { return token === expectedToken; }`,
    null,
    'src/app.js',
  );
  if (statuses) file.statuses = statuses;
  const broken = check('function (', null, 'src/broken.js');
  return summarize([file, broken], { config: starter, mode, base: mode === 'check' ? 'abc123' : null });
}

test('summary counts blocking findings and fails on file errors', () => {
  const report = sample();
  assert.equal(report.stats.findings, 2);
  assert.equal(report.stats.blocking, 2);
  assert.equal(report.errors.length, 1);
  assert.equal(report.verdict, 'fail');
});

test('check mode blocks only new findings unless strict', () => {
  const file = check(`res.sendFile(req.query.f);`, 'PB-PATH-001', 'a.js');
  file.statuses = ['existing'];
  assert.equal(summarize([file], { config: starter, mode: 'check' }).verdict, 'pass');
  assert.equal(summarize([file], { config: starter, mode: 'check', strict: true }).verdict, 'fail');
});

test('text output lists findings with their trace and verdict', () => {
  const text = toText(sample());
  assert.match(text, /src\/app\.js/);
  assert.match(text, /PB-PATH-001/);
  assert.match(text, /PB-TIMING-001/);
  assert.match(text, /src\/broken\.js[\s\S]*error {2}Could not parse/);
  assert.match(text, /FAIL {2}2 violations, 1 file error/);
  assert.ok(!text.includes('\u001b['));
  assert.ok(toText(sample(), { color: true }).includes('\u001b[31m'));
});

test('JSON output round-trips', () => {
  const parsed = JSON.parse(toJson(sample()));
  assert.equal(parsed.verdict, 'fail');
  assert.equal(parsed.findings[0].file, 'src/app.js');
});

test('SARIF output follows the 2.1.0 shape GitHub expects', () => {
  const sarif = JSON.parse(toSarif(sample({ mode: 'check', statuses: ['new', 'existing'] })));
  assert.equal(sarif.version, '2.1.0');
  const [run] = sarif.runs;
  assert.equal(run.tool.driver.rules.length, 4);
  const rule = run.tool.driver.rules.find((r) => r.id === 'PB-PATH-001');
  assert.equal(rule.properties['security-severity'], '8.0');
  assert.ok(rule.properties.tags.includes('external/cwe/cwe-22'));
  assert.equal(run.results.length, 2);
  const [first, second] = run.results;
  assert.equal(first.ruleId, 'PB-PATH-001');
  assert.equal(run.tool.driver.rules[first.ruleIndex].id, first.ruleId);
  assert.equal(first.level, 'error');
  assert.equal(first.baselineState, 'new');
  assert.equal(second.baselineState, 'unchanged');
  assert.equal(second.level, 'note');
  assert.deepEqual(first.locations[0].physicalLocation.region, { startLine: 1, startColumn: 1, endLine: 1, endColumn: 26 });
  assert.equal(first.locations[0].physicalLocation.artifactLocation.uri, 'src/app.js');
  assert.match(first.partialFingerprints['patchback/v1'], /^[0-9a-f]{8}$/);
  assert.equal(run.invocations[0].executionSuccessful, false);
});

test('fingerprint hash is stable', () => {
  assert.equal(fnv1a('patchback'), fnv1a('patchback'));
  assert.notEqual(fnv1a('a'), fnv1a('b'));
});

test('GitHub annotations escape their data', () => {
  assert.equal(escapeData('50%\nnext\r'), '50%25%0Anext%0D');
  assert.equal(escapeProperty('a:b,c'), 'a%3Ab%2Cc');
  const out = toGithub(sample({ mode: 'check', statuses: ['new', 'existing'] }));
  assert.match(out, /^::error file=src\/broken\.js,line=1,col=\d+,title=PATCHBACK%3A file could not be checked::/m);
  assert.match(out, /^::error file=src\/app\.js,line=1,col=1,endLine=1,endColumn=26,title=PATCHBACK PB-PATH-001%3A /m);
  assert.match(out, /^::warning file=src\/app\.js,line=2,.*::Already present at the base revision\./m);
  assert.match(out, /^PATCHBACK failed: 1 blocking violation, 1 file error\.$/m);
  for (const line of out.trim().split('\n')) assert.doesNotMatch(line, /\r/);
});

test('Markdown summary escapes table cells', () => {
  const md = toMarkdown(sample());
  assert.match(md, /^## PATCHBACK: 2 blocking violations/);
  assert.match(md, /\| Blocking \| `src\/app\.js:1` \|/);
  assert.match(md, /Files that could not be checked/);
  const report = sample();
  report.findings[0].message = 'a | b <script>';
  assert.match(toMarkdown(report), /a \\\| b &lt;script>/);
});
