import { test } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeSource } from '../src/analyze.js';
import { normalizeConfig } from '../src/config.js';
import { check, starter } from './helpers.js';

test('explains how an unchecked value reaches a sink through a helper', () => {
  const result = check(
    `
function sendAsset(res, filePath) {
  return res.sendFile(filePath);
}
app.get('/f', (req, res) => {
  const safePath = path.resolve(root, req.query.file);
  sendAsset(res, safePath);
});`,
    'PB-PATH-001',
  );
  assert.equal(result.findings.length, 1);
  const [finding] = result.findings;
  assert.equal(finding.invariantId, 'PB-PATH-001');
  assert.equal(finding.cwe, 'CWE-22');
  assert.equal(finding.line, 3);
  assert.equal(finding.column, 10);
  assert.match(finding.message, /res\.sendFile\(\) receives `filePath`/);
  assert.deepEqual(finding.trace, [
    '`filePath` is parameter 2 of `sendAsset()`',
    '`sendAsset()` is called on line 7 with `safePath`',
    '`safePath` is set on line 6 from `path.resolve(root, req.query.file)`',
    '`path.resolve(root, req.query.file)` is not checked or sanitized',
  ]);
});

test('a comment that mentions the guard does not count', () => {
  const result = check(`// safePath.startsWith(root) was here\nres.sendFile(req.query.f);`, 'PB-PATH-001');
  assert.equal(result.findings.length, 1);
});

test('a check that does not stop execution does not count', () => {
  const code = `
const p = path.resolve(root, req.query.f);
if (!p.startsWith(root + path.sep)) { console.warn('outside root'); }
res.sendFile(p);`;
  assert.equal(check(code, 'PB-PATH-001').findings.length, 1);
  assert.equal(check(code.replace("console.warn('outside root');", 'throw new Error();'), 'PB-PATH-001').findings.length, 0);
});

test('checks do not cross function boundaries', () => {
  const code = `
const p = path.resolve(root, req.query.f);
if (!p.startsWith(root)) process.exit(1);
setTimeout(() => {
  const q = path.resolve(root, req.query.g);
  res.sendFile(q);
});`;
  assert.equal(check(code, 'PB-PATH-001').findings.length, 1);
});

test('process.exit() counts as leaving the block', () => {
  const code = `
const p = path.resolve(root, process.argv[2]);
if (!p.startsWith(root + path.sep)) process.exit(1);
res.sendFile(p);`;
  assert.equal(check(code, 'PB-PATH-001').findings.length, 0);
});

test('exported helpers are reported because outside callers cannot be checked', () => {
  const result = check(`export function sendAsset(res, p) { return res.sendFile(p); }`, 'PB-PATH-001');
  assert.equal(result.findings.length, 1);
  assert.match(result.findings[0].trace[1], /is exported/);
});

test('helpers used as values are reported', () => {
  const result = check(`function send(res, p) { res.sendFile(p); }\nrouter.use(send);`, 'PB-PATH-001');
  assert.match(result.findings[0].trace[1], /used as a value on line 2/);
});

test('recursive helpers are judged by their outside callers', () => {
  const code = `
const path = require('node:path');
function walk(res, p, depth) {
  if (depth > 0) return walk(res, p, depth - 1);
  return res.sendFile(p);
}
walk(res, path.join(__dirname, 'index.html'), 3);`;
  assert.equal(check(code, 'PB-PATH-001').findings.length, 0);
});

test('spread and apply arguments are reported as unverifiable', () => {
  const spread = check(`const { exec } = require('child_process');\nexec(...args);`, 'PB-CMD-001');
  assert.match(spread.findings[0].message, /spread arguments/);
  const apply = check(`const { exec } = require('child_process');\nexec.apply(null, args);`, 'PB-CMD-001');
  assert.match(apply.findings[0].message, /\.apply\(\)/);
});

test('import aliases and require member access are resolved', () => {
  const cases = [
    `import { exec as run } from 'child_process';\nrun(cmd);`,
    `import * as cp from 'node:child_process';\ncp.execSync(cmd);`,
    `const run = require('child_process').exec;\nrun(cmd);`,
    `const { exec: run } = require('child_process');\nrun(cmd);`,
    `require('child_process').exec(cmd);`,
  ];
  for (const code of cases) assert.equal(check(code, 'PB-CMD-001').findings.length, 1, code);
});

test('a local function that shares a sink name is not a sink', () => {
  assert.equal(check(`function exec(x) { return x; }\nexec(req.query.cmd);`, 'PB-CMD-001').findings.length, 0);
});

test('global call patterns match only unshadowed globals', () => {
  const config = normalizeConfig({
    invariants: [{ id: 'EVAL', sink: { call: 'eval' }, guard: { sanitize: ['never'] } }],
  });
  assert.equal(analyzeSource('eval(input);', config).findings.length, 1);
  assert.equal(analyzeSource('globalThis.eval(input);', config).findings.length, 1);
  assert.equal(analyzeSource('const eval2 = 1; function f(eval) { eval(input); }', config).findings.length, 0);
});

test('custom argument positions', () => {
  const config = normalizeConfig({
    invariants: [{ id: 'W', sink: { call: 'fs.writeFile', args: [1] }, guard: { sanitize: ['clean'] } }],
  });
  const code = (data) => `const fs = require('fs');\nfs.writeFile(req.query.name, ${data});`;
  assert.equal(analyzeSource(code('req.body'), config).findings.length, 1);
  assert.equal(analyzeSource(code('clean(req.body)'), config).findings.length, 0);
});

test('custom message is prefixed', () => {
  const config = normalizeConfig({
    invariants: [{ id: 'M', message: 'See SEC-142.', sink: { call: '*.sendFile' }, guard: { check: ['ok'] } }],
  });
  assert.match(analyzeSource('res.sendFile(x);', config).findings[0].message, /^See SEC-142\. /);
});

test('parses TypeScript and TSX by extension', () => {
  const ts = check(`const p = req.query.f as string;\nres.sendFile(p!);`, 'PB-PATH-001', 'a.ts');
  assert.equal(ts.errors.length, 0);
  assert.equal(ts.findings.length, 1);
  const tsx = check(`const View = (p: { f: string }) => <a href={p.f} />;\nres.sendFile(x);`, 'PB-PATH-001', 'a.tsx');
  assert.equal(tsx.errors.length, 0);
});

test('unparseable files are errors, never a pass', () => {
  const result = check('function (', null);
  assert.equal(result.findings.length, 0);
  assert.equal(result.errors.length, 1);
  assert.equal(result.errors[0].line, 1);
  assert.match(result.errors[0].message, /Could not parse/);
});

test('non-text input is an error', () => {
  assert.equal(analyzeSource(undefined, starter).errors.length, 1);
});

test('no invariants means nothing to check', () => {
  const result = analyzeSource('res.sendFile(x)', { invariants: [] });
  assert.deepEqual([result.findings, result.errors, result.sinksChecked], [[], [], 0]);
});

test('counts sinks and orders findings by position', () => {
  const result = check(`res.sendFile(b);\nres.sendFile(a);\nres.sendFile('/static/x');`, 'PB-PATH-001');
  assert.equal(result.sinksChecked, 3);
  assert.deepEqual(result.findings.map((f) => f.line), [1, 2]);
});

test('fingerprints ignore line numbers', () => {
  const a = check(`res.sendFile(req.query.f);`, 'PB-PATH-001').findings[0];
  const b = check(`\n\n\nres.sendFile(req.query.f);`, 'PB-PATH-001').findings[0];
  assert.equal(a.fingerprint, b.fingerprint);
  assert.notEqual(a.line, b.line);
});

test('a parameter reassigned inside the function is not trusted', () => {
  const code = `
function send(res, p) {
  p = req.query.raw;
  res.sendFile(p);
}
send(res, '/srv/static/index.html');`;
  const result = check(code, 'PB-PATH-001');
  assert.equal(result.findings.length, 1);
  assert.match(result.findings[0].trace[0], /reassigned inside the function/);
});

test('loop variables explain where they come from', () => {
  const result = check(`for (const f of req.body.files) res.sendFile(f);`, 'PB-PATH-001');
  assert.match(result.findings[0].trace[0], /loop variable over `req\.body\.files`/);
});
