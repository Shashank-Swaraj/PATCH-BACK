/**
 * Benchmark corpus: small, hand-written programs, each checked against one
 * invariant from the starter config (src/templates.js).
 *
 * `truth` is what a careful human reviewer would say:
 *   vulnerable  the protected sink can be reached without the guard
 *   safe        every path to the sink passes the guard, or no untrusted data reaches it
 *
 * `limitation` marks cases PATCHBACK gets wrong today. They stay in the corpus
 * and count against the scores, so the published numbers are honest.
 * test/benchmark.test.js fails if any case changes outcome.
 */
export const corpus = [
  // ---------------------------------------------------------------- CWE-22
  {
    id: 'path-01',
    invariant: 'PB-PATH-001',
    title: 'Refactor moves sendFile into a helper and drops the guard',
    truth: 'vulnerable',
    code: `
const path = require('node:path');
const root = path.resolve(__dirname, 'public');

function sendAsset(res, filePath) {
  return res.sendFile(filePath);
}

app.get('/file', (req, res) => {
  const safePath = path.resolve(root, String(req.query.file ?? ''));
  return sendAsset(res, safePath);
});`,
  },
  {
    id: 'path-02',
    invariant: 'PB-PATH-001',
    title: 'Refactor renames variables; guard kept',
    truth: 'safe',
    code: `
const path = require('path');
const root = path.resolve(__dirname, 'public');

app.get('/file', (req, res) => {
  const safePath = path.resolve(root, req.query.file);
  if (!safePath.startsWith(root + path.sep)) {
    return res.sendStatus(403);
  }
  const fileToSend = safePath;
  res.sendFile(fileToSend);
});`,
  },
  {
    id: 'path-03',
    invariant: 'PB-PATH-001',
    title: 'Guard name appears only in a comment',
    truth: 'vulnerable',
    code: `
app.get('/file', (req, res) => {
  // TODO: put the startsWith(root) check back
  res.sendFile(req.query.file);
});`,
  },
  {
    id: 'path-04',
    invariant: 'PB-PATH-001',
    title: 'Guard checks a different variable',
    truth: 'vulnerable',
    code: `
app.get('/file', (req, res) => {
  const name = String(req.query.name);
  if (!name.startsWith('report-')) return res.sendStatus(400);
  res.sendFile(path.resolve(root, req.query.file));
});`,
  },
  {
    id: 'path-05',
    invariant: 'PB-PATH-001',
    title: 'Guard sits in a branch that never runs',
    truth: 'vulnerable',
    code: `
app.get('/file', (req, res) => {
  const p = path.resolve(root, req.query.file);
  if (process.env.LEGACY_MODE === 'on') {
    if (!p.startsWith(root + path.sep)) return res.sendStatus(403);
  }
  res.sendFile(p);
});`,
  },
  {
    id: 'path-06',
    invariant: 'PB-PATH-001',
    title: 'Sink called through a computed property name',
    truth: 'vulnerable',
    code: `
app.get('/file', (req, res) => {
  res['send' + 'File'](path.resolve(root, req.query.file));
});`,
  },
  {
    id: 'path-07',
    invariant: 'PB-PATH-001',
    title: 'Sink called through a bound alias',
    truth: 'vulnerable',
    code: `
app.get('/file', (req, res) => {
  const send = res.sendFile.bind(res);
  send(path.resolve(root, req.query.file));
});`,
  },
  {
    id: 'path-08',
    invariant: 'PB-PATH-001',
    title: 'Guard stored in a boolean before the check',
    truth: 'safe',
    code: `
const path = require('node:path');
const root = path.resolve(__dirname, 'public');

app.get('/file', (req, res) => {
  const safePath = path.resolve(root, String(req.query.file ?? ''));
  const relative = path.relative(root, safePath);
  const inside = relative !== '' && !relative.startsWith('..' + path.sep) && !path.isAbsolute(relative);
  if (!inside) {
    return res.sendStatus(403);
  }
  return res.sendFile(safePath);
});`,
  },
  {
    id: 'path-09',
    invariant: 'PB-PATH-001',
    title: 'Helper performs the guard itself',
    truth: 'safe',
    code: `
function sendAsset(res, filePath) {
  if (!filePath.startsWith(root + path.sep)) throw new Error('outside root');
  return res.sendFile(filePath);
}
app.get('/file', (req, res) => sendAsset(res, path.resolve(root, req.query.file)));`,
  },
  {
    id: 'path-10',
    invariant: 'PB-PATH-001',
    title: 'Every caller of the helper checks first',
    truth: 'safe',
    code: `
function sendAsset(res, filePath) {
  return res.sendFile(filePath);
}
app.get('/a', (req, res) => {
  const p = path.resolve(root, req.query.file);
  if (!p.startsWith(root + path.sep)) return res.sendStatus(403);
  sendAsset(res, p);
});
app.get('/b', (req, res) => {
  const p = path.resolve(root, req.params.name);
  if (p.startsWith(root + path.sep)) {
    sendAsset(res, p);
  }
});`,
  },
  {
    id: 'path-11',
    invariant: 'PB-PATH-001',
    title: 'A new route calls the helper without the check',
    truth: 'vulnerable',
    code: `
function sendAsset(res, filePath) {
  return res.sendFile(filePath);
}
app.get('/a', (req, res) => {
  const p = path.resolve(root, req.query.file);
  if (!p.startsWith(root + path.sep)) return res.sendStatus(403);
  sendAsset(res, p);
});
app.get('/b', (req, res) => {
  sendAsset(res, path.resolve(root, req.params.name));
});`,
  },
  {
    id: 'path-12',
    invariant: 'PB-PATH-001',
    title: 'Check sends a 403 but forgets to return',
    truth: 'vulnerable',
    code: `
app.get('/file', (req, res) => {
  const p = path.resolve(root, req.query.file);
  if (!p.startsWith(root + path.sep)) {
    res.status(403).send('Forbidden');
  }
  res.sendFile(p);
});`,
  },
  {
    id: 'path-13',
    invariant: 'PB-PATH-001',
    title: 'Constant path built from __dirname',
    truth: 'safe',
    code: `
const path = require('node:path');
app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));`,
  },
  {
    id: 'path-14',
    invariant: 'PB-PATH-001',
    title: 'Value replaced after the check',
    truth: 'vulnerable',
    code: `
app.get('/file', (req, res) => {
  let p = path.resolve(root, req.query.file);
  if (!p.startsWith(root + path.sep)) return res.sendStatus(403);
  if (req.query.raw) p = req.query.raw;
  res.sendFile(p);
});`,
  },
  {
    id: 'path-15',
    invariant: 'PB-PATH-001',
    title: 'Assertion helper that throws',
    truth: 'safe',
    code: `
app.get('/file', (req, res) => {
  const p = path.resolve(root, req.query.file);
  assertInsideRoot(p);
  res.sendFile(p);
});`,
  },
  {
    id: 'path-16',
    invariant: 'PB-PATH-001',
    title: 'fs.readFile through an ES module import (TypeScript)',
    truth: 'vulnerable',
    filename: 'route.ts',
    code: `
import { readFile } from 'node:fs/promises';
import type { Request, Response } from 'express';

export async function handler(req: Request, res: Response): Promise<void> {
  const name = req.query.name as string;
  res.send(await readFile(\`/srv/reports/\${name}\`, 'utf8'));
}`,
  },
  {
    id: 'path-17',
    invariant: 'PB-PATH-001',
    title: 'Check written as a ternary',
    truth: 'safe',
    code: `
app.get('/file', (req, res) => {
  const p = path.resolve(root, req.query.file);
  return p.startsWith(root + path.sep) ? res.sendFile(p) : res.sendStatus(403);
});`,
  },
  {
    id: 'path-18',
    invariant: 'PB-PATH-001',
    title: 'Unrelated sendFile-free route added',
    truth: 'safe',
    code: `
app.get('/health', (req, res) => {
  res.json({ status: 'ok', uptime: process.uptime() });
});`,
  },

  // ---------------------------------------------------------------- CWE-78
  {
    id: 'cmd-01',
    invariant: 'PB-CMD-001',
    title: 'Template literal refactor drops shellEscape',
    truth: 'vulnerable',
    code: `
const { exec } = require('child_process');
app.get('/ping', (req, res) => {
  exec(\`ping -c 1 \${req.query.host}\`, (err, out) => res.send(out));
});`,
  },
  {
    id: 'cmd-02',
    invariant: 'PB-CMD-001',
    title: 'Input escaped in a concatenation',
    truth: 'safe',
    code: `
const { exec } = require('child_process');
app.get('/ping', (req, res) => {
  exec('ping -c 1 ' + shellEscape(req.query.host), (err, out) => res.send(out));
});`,
  },
  {
    id: 'cmd-03',
    invariant: 'PB-CMD-001',
    title: 'Escape applied to the wrong value',
    truth: 'vulnerable',
    code: `
const { exec } = require('child_process');
app.get('/ping', (req, res) => {
  const count = shellEscape(req.query.count);
  exec('ping -c ' + count + ' ' + req.query.host);
});`,
  },
  {
    id: 'cmd-04',
    invariant: 'PB-CMD-001',
    title: 'Namespace require with node: prefix',
    truth: 'vulnerable',
    code: `
const cp = require('node:child_process');
app.post('/convert', (req, res) => {
  cp.exec('convert ' + req.body.file + ' out.png');
});`,
  },
  {
    id: 'cmd-05',
    invariant: 'PB-CMD-001',
    title: 'Sink called with .call()',
    truth: 'vulnerable',
    code: `
import { exec } from 'node:child_process';
app.get('/ping', (req, res) => {
  exec.call(null, 'ping ' + req.query.host);
});`,
  },
  {
    id: 'cmd-06',
    invariant: 'PB-CMD-001',
    title: 'Constant command',
    truth: 'safe',
    code: `
const { execSync } = require('child_process');
const head = execSync('git rev-parse HEAD').toString().trim();`,
  },
  {
    id: 'cmd-07',
    invariant: 'PB-CMD-001',
    title: 'Escaped command built in a variable',
    truth: 'safe',
    code: `
const { exec } = require('child_process');
function ping(host) {
  const command = 'ping -c 1 ' + shellEscape(host);
  exec(command);
}
ping(process.argv[2]);`,
  },
  {
    id: 'cmd-08',
    invariant: 'PB-CMD-001',
    title: 'A different exec (database client) is not a shell sink',
    truth: 'safe',
    code: `
app.get('/report', async (req, res) => {
  res.json(await db.exec('SELECT * FROM reports WHERE id = $1', [req.query.id]));
});`,
  },
  {
    id: 'cmd-09',
    invariant: 'PB-CMD-001',
    title: 'Unescaped value passed through two helpers',
    truth: 'vulnerable',
    code: `
const { exec } = require('child_process');
function run(cmd) { return exec(cmd); }
function ping(host) { return run('ping -c 1 ' + host); }
app.get('/ping', (req, res) => ping(req.query.host));`,
  },

  // -------------------------------------------------------------- CWE-1321
  {
    id: 'proto-01',
    invariant: 'PB-PROTO-001',
    title: 'Deep merge loses its prototype-key check',
    truth: 'vulnerable',
    code: `
function merge(target, source) {
  for (const key of Object.keys(source)) {
    if (source[key] && typeof source[key] === 'object') {
      if (!target[key]) target[key] = {};
      merge(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}`,
  },
  {
    id: 'proto-02',
    invariant: 'PB-PROTO-001',
    title: 'Deep merge with the check in place',
    truth: 'safe',
    code: `
function merge(target, source) {
  for (const key of Object.keys(source)) {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;
    target[key] = source[key];
  }
  return target;
}`,
  },
  {
    id: 'proto-03',
    invariant: 'PB-PROTO-001',
    title: 'Array index and plain assignments are not object-key writes',
    truth: 'safe',
    code: `
let total = 0;
total = a + b;
for (let i = 0; i < items.length; i++) {
  out[i] = items[i] * 2;
}`,
  },
  {
    id: 'proto-04',
    invariant: 'PB-PROTO-001',
    title: 'forEach over Object.keys without a check',
    truth: 'vulnerable',
    code: `
function assign(target, source) {
  Object.keys(source).forEach((key) => {
    target[key] = source[key];
  });
}`,
  },
  {
    id: 'proto-05',
    invariant: 'PB-PROTO-001',
    title: 'Target has no prototype',
    truth: 'safe',
    code: `
function toMap(source) {
  const out = Object.create(null);
  for (const key in source) out[key] = source[key];
  return out;
}`,
  },
  {
    id: 'proto-06',
    invariant: 'PB-PROTO-001',
    title: 'Blocked keys held in a Set',
    truth: 'safe',
    code: `
const BLOCKED = new Set(['__proto__', 'constructor', 'prototype']);
function copy(target, source) {
  for (const [key, value] of Object.entries(source)) {
    if (BLOCKED.has(key)) continue;
    target[key] = value;
  }
}`,
  },
  {
    id: 'proto-07',
    invariant: 'PB-PROTO-001',
    title: 'for...in loop without a check',
    truth: 'vulnerable',
    code: `
function extend(target, source) {
  for (const key in source) {
    target[key] = source[key];
  }
}`,
  },

  // --------------------------------------------------------------- CWE-208
  {
    id: 'timing-01',
    invariant: 'PB-TIMING-001',
    title: 'Fix reverted to ===',
    truth: 'vulnerable',
    code: `
function verifyToken(token, expectedToken) {
  return token === expectedToken;
}`,
  },
  {
    id: 'timing-02',
    invariant: 'PB-TIMING-001',
    title: 'Constant-time comparison',
    truth: 'safe',
    code: `
const crypto = require('node:crypto');
function verifyToken(token, expectedToken) {
  const a = Buffer.from(token);
  const b = Buffer.from(expectedToken);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}`,
  },
  {
    id: 'timing-03',
    invariant: 'PB-TIMING-001',
    title: 'Non-secret comparisons',
    truth: 'safe',
    code: `
if (user.role === 'admin') grant();
if (token === undefined) reject();
if (typeof token !== 'string') reject();
if (req.headers.authorization === '') reject();`,
  },
  {
    id: 'timing-04',
    invariant: 'PB-TIMING-001',
    title: 'HMAC digest compared with !==',
    truth: 'vulnerable',
    code: `
const crypto = require('node:crypto');
app.post('/hook', (req, res) => {
  const digest = crypto.createHmac('sha256', key).update(req.body).digest('hex');
  if (digest !== req.get('x-hub-signature')) return res.sendStatus(401);
  res.sendStatus(204);
});`,
  },

  // ------------------------------------------------------ known limitations
  {
    id: 'limit-01',
    invariant: 'PB-PATH-001',
    title: 'Check points the wrong way (blocks good paths, allows bad ones)',
    truth: 'vulnerable',
    limitation: 'PATCHBACK confirms a check exists and stops execution, but not which way it points.',
    code: `
app.get('/file', (req, res) => {
  const p = path.resolve(root, req.query.file);
  if (p.startsWith(root + path.sep)) return res.sendStatus(403);
  res.sendFile(p);
});`,
  },
  {
    id: 'limit-02',
    invariant: 'PB-PATH-001',
    title: 'Prefix check without a separator (/public-evil passes)',
    truth: 'vulnerable',
    limitation: 'PATCHBACK checks that the guard is present, not that the guard itself is correct.',
    code: `
app.get('/file', (req, res) => {
  const p = path.resolve(root, req.query.file);
  if (!p.startsWith(root)) return res.sendStatus(403);
  res.sendFile(p);
});`,
  },
  {
    id: 'limit-03',
    invariant: 'PB-PATH-001',
    title: 'Method name chosen at run time',
    truth: 'vulnerable',
    limitation: 'Calls whose method name is not a constant are not matched against sinks.',
    code: `
app.get('/file', (req, res) => {
  const method = req.query.inline ? 'sendFile' : 'download';
  res[method](path.resolve(root, req.query.file));
});`,
  },
  {
    id: 'limit-04',
    invariant: 'PB-PATH-001',
    title: 'Check done in middleware and stored on req',
    truth: 'safe',
    limitation: 'Values passed between functions through object properties (req.safePath) are not followed.',
    code: `
function validatePath(req, res, next) {
  const p = path.resolve(root, req.query.file);
  if (!p.startsWith(root + path.sep)) return res.sendStatus(403);
  req.safePath = p;
  next();
}
app.get('/file', validatePath, (req, res) => res.sendFile(req.safePath));`,
  },
];
