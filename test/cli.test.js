import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const BIN = path.join(ROOT, 'bin', 'patchback.js');
const EXAMPLE = path.join(ROOT, 'examples', 'express-app');

function run(args, cwd) {
  const result = spawnSync(process.execPath, [BIN, ...args], {
    cwd,
    encoding: 'utf8',
    env: { ...process.env, NO_COLOR: '1', GITHUB_STEP_SUMMARY: '' },
  });
  return { code: result.status, stdout: result.stdout, stderr: result.stderr };
}

function tempCopyOfExample() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'patchback-'));
  fs.cpSync(EXAMPLE, dir, { recursive: true });
  return dir;
}

function edit(file, from, to) {
  const text = fs.readFileSync(file, 'utf8');
  assert.ok(text.includes(from), `expected to find ${JSON.stringify(from)}`);
  fs.writeFileSync(file, text.replace(from, to));
}

function git(dir, ...args) {
  execFileSync('git', args, { cwd: dir, stdio: 'pipe' });
}

function initRepo(dir) {
  git(dir, 'init', '-q', '-b', 'main');
  git(dir, 'config', 'user.email', 'test@example.com');
  git(dir, 'config', 'user.name', 'Test');
  git(dir, 'config', 'commit.gpgsign', 'false');
  git(dir, 'add', '-A');
  git(dir, 'commit', '-q', '-m', 'base');
}

const FIXES = [
  ['PB-PATH-001', '  if (!safePath.startsWith(PUBLIC_ROOT + path.sep)) {\n    return res.sendStatus(403);\n  }\n', ''],
  ['PB-CMD-001', '${shellEscape(host)}', '${host}'],
  ['PB-PROTO-001', "    if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;\n", ''],
  ['PB-TIMING-001', 'return a.length === b.length && crypto.timingSafeEqual(a, b);', 'return expected === signature;'],
];

test('--version and --help', () => {
  assert.match(run(['--version'], ROOT).stdout, /^\d+\.\d+\.\d+\n$/);
  const help = run(['--help'], ROOT);
  assert.equal(help.code, 0);
  assert.match(help.stdout, /patchback check --base <rev>/);
  assert.equal(run([], ROOT).code, 2);
});

test('usage and config errors exit with 2', () => {
  assert.equal(run(['frobnicate'], ROOT).code, 2);
  assert.equal(run(['scan', '--format', 'xml'], ROOT).code, 2);
  assert.equal(run(['scan', '--bogus'], ROOT).code, 2);
  const missing = run(['scan', '--config', 'nope.yml'], ROOT);
  assert.equal(missing.code, 2);
  assert.match(missing.stderr, /Config file not found/);
  const dir = tempCopyOfExample();
  fs.writeFileSync(path.join(dir, '.patchback.yml'), 'invariants: []\n');
  assert.match(run(['scan'], dir).stderr, /non-empty list/);
});

test('the example app passes', () => {
  const result = run(['scan', '--config', '.patchback.yml'], EXAMPLE);
  assert.equal(result.code, 0, result.stdout + result.stderr);
  assert.match(result.stdout, /PASS {2}0 violations/);
});

for (const [id, from, to] of FIXES) {
  test(`removing the fix behind ${id} fails the scan`, () => {
    const dir = tempCopyOfExample();
    edit(path.join(dir, 'server.js'), from, to);
    const result = run(['scan'], dir);
    assert.equal(result.code, 1, result.stdout);
    assert.match(result.stdout, new RegExp(id));
    for (const [other] of FIXES.filter(([x]) => x !== id)) assert.doesNotMatch(result.stdout, new RegExp(other));
  });
}

test('a file that cannot be parsed fails the scan', () => {
  const dir = tempCopyOfExample();
  fs.writeFileSync(path.join(dir, 'broken.js'), 'function (');
  const result = run(['scan'], dir);
  assert.equal(result.code, 1);
  assert.match(result.stdout, /broken\.js[\s\S]*Could not parse/);
});

test('ignore and files globs limit what is checked', () => {
  const dir = tempCopyOfExample();
  fs.mkdirSync(path.join(dir, 'test'));
  fs.writeFileSync(path.join(dir, 'test', 'fixture.js'), 'res.sendFile(req.query.f);');
  assert.equal(run(['scan'], dir).code, 1);
  fs.appendFileSync(path.join(dir, '.patchback.yml'), '\nignore: ["test/**"]\n');
  assert.equal(run(['scan'], dir).code, 0);
});

test('--output, --sarif and machine formats', () => {
  const dir = tempCopyOfExample();
  edit(path.join(dir, 'server.js'), ...FIXES[1].slice(1));
  const result = run(['scan', '--format', 'json', '--output', 'out/report.json', '--sarif', 'out/report.sarif'], dir);
  assert.equal(result.code, 1);
  assert.equal(result.stdout, '');
  const report = JSON.parse(fs.readFileSync(path.join(dir, 'out', 'report.json'), 'utf8'));
  assert.equal(report.findings[0].invariantId, 'PB-CMD-001');
  const sarif = JSON.parse(fs.readFileSync(path.join(dir, 'out', 'report.sarif'), 'utf8'));
  assert.equal(sarif.runs[0].results[0].ruleId, 'PB-CMD-001');
  assert.match(run(['scan', '-f', 'github'], dir).stdout, /^::error file=server\.js/m);
  assert.match(run(['scan', '-f', 'markdown'], dir).stdout, /^## PATCHBACK: 1 blocking violation/);
});

test('init writes a starter config and will not overwrite it', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'patchback-init-'));
  assert.equal(run(['init'], dir).code, 0);
  assert.match(fs.readFileSync(path.join(dir, '.patchback.yml'), 'utf8'), /PB-PATH-001/);
  assert.equal(run(['init'], dir).code, 2);
  assert.equal(run(['init', '--force'], dir).code, 0);
  fs.writeFileSync(path.join(dir, 'app.js'), "res.sendFile('/srv/static/index.html');");
  assert.equal(run(['scan'], dir).code, 0);
});

test('check fails only on violations the change introduces', () => {
  const dir = tempCopyOfExample();
  fs.writeFileSync(path.join(dir, 'legacy.js'), 'res.sendFile(req.query.old);\n');
  initRepo(dir);

  // Nothing changed yet.
  assert.equal(run(['check', '--base', 'HEAD'], dir).code, 0);

  // Touching a file with an old violation does not block.
  fs.appendFileSync(path.join(dir, 'legacy.js'), '// unrelated edit\n');
  const touched = run(['check', '--base', 'HEAD'], dir);
  assert.equal(touched.code, 0, touched.stdout);
  assert.match(touched.stdout, /1 already at base \(not blocking\)/);
  assert.equal(run(['check', '--base', 'HEAD', '--strict'], dir).code, 1);

  // Removing a fix does block, and only the changed file is checked.
  edit(path.join(dir, 'server.js'), ...FIXES[0].slice(1));
  const broken = run(['check', '--base', 'HEAD'], dir);
  assert.equal(broken.code, 1, broken.stdout);
  assert.match(broken.stdout, /PB-PATH-001/);
  assert.match(broken.stdout, /1 new violation/);

  // A new untracked file is checked too.
  git(dir, 'checkout', '-q', '--', 'server.js');
  fs.writeFileSync(path.join(dir, 'new-route.js'), 'res.sendFile(req.params.p);\n');
  assert.equal(run(['check', '--base', 'HEAD'], dir).code, 1);
});

test('check reads invariants from the base, so a change cannot delete the rule that blocks it', () => {
  const dir = tempCopyOfExample();
  initRepo(dir);
  edit(path.join(dir, 'server.js'), ...FIXES[0].slice(1));
  const config = path.join(dir, '.patchback.yml');
  const text = fs.readFileSync(config, 'utf8');
  fs.writeFileSync(config, text.replace(/ {2}- id: PB-PATH-001[\s\S]*?(?= {2}- id: PB-CMD-001)/, ''));

  const result = run(['check', '--base', 'HEAD'], dir);
  assert.equal(result.code, 1, result.stdout);
  assert.match(result.stdout, /This change edits \.patchback\.yml\. The base version was used/);
  assert.equal(run(['check', '--base', 'HEAD', '--config-from', 'head'], dir).code, 0);
});

test('check rejects revisions that look like options', () => {
  const dir = tempCopyOfExample();
  initRepo(dir);
  const result = run(['check', '--base=--output=/tmp/x'], dir);
  assert.equal(result.code, 2);
  assert.match(result.stderr, /Invalid revision/);
  assert.match(run(['check'], dir).stderr, /needs --base/);
});
