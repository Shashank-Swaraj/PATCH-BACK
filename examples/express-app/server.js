// Example service with four past security fixes in place.
// `npm run scan:example` checks it against examples/express-app/.patchback.yml.
// test/cli.test.js removes each fix in turn and expects PATCHBACK to block it.
const path = require('node:path');
const crypto = require('node:crypto');
const { execFile, exec } = require('node:child_process');
const express = require('express');
const { shellEscape } = require('./shell');

const app = express();
const PUBLIC_ROOT = path.resolve(__dirname, 'public');

// Fix 1 (CWE-22): downloads must stay inside PUBLIC_ROOT.
function sendAsset(res, filePath) {
  return res.sendFile(filePath);
}

app.get('/download', (req, res) => {
  const requested = String(req.query.file ?? '');
  const safePath = path.resolve(PUBLIC_ROOT, requested);
  if (!safePath.startsWith(PUBLIC_ROOT + path.sep)) {
    return res.sendStatus(403);
  }
  return sendAsset(res, safePath);
});

// Fix 2 (CWE-78): the host is escaped before it reaches the shell.
app.get('/ping', (req, res) => {
  const host = String(req.query.host ?? '');
  exec(`ping -c 1 ${shellEscape(host)}`, (error, stdout) => {
    res.type('text').send(error ? 'unreachable' : stdout);
  });
});

// No shell at all is better still; execFile is not a sink here.
app.get('/version', (req, res) => {
  execFile('git', ['--version'], (error, stdout) => res.type('text').send(stdout));
});

// Fix 3 (CWE-1321): merging user settings skips prototype keys.
function mergeSettings(target, source) {
  for (const key of Object.keys(source)) {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;
    const value = source[key];
    if (value && typeof value === 'object' && !Array.isArray(value)) {
      if (!target[key] || typeof target[key] !== 'object') target[key] = {};
      mergeSettings(target[key], value);
    } else {
      target[key] = value;
    }
  }
  return target;
}

app.post('/settings', express.json(), (req, res) => {
  res.json(mergeSettings({ theme: 'light' }, req.body));
});

// Fix 4 (CWE-208): webhook signatures are compared in constant time.
function verifySignature(payload, signature, secret) {
  const expected = crypto.createHmac('sha256', secret).update(payload).digest('hex');
  const a = Buffer.from(expected);
  const b = Buffer.from(String(signature));
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

app.post('/webhook', express.text({ type: '*/*' }), (req, res) => {
  const ok = verifySignature(req.body, req.get('x-signature'), process.env.WEBHOOK_SECRET ?? '');
  res.sendStatus(ok ? 204 : 401);
});

module.exports = { app, mergeSettings, verifySignature };
