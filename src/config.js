import { parse as parseYaml } from 'yaml';

/**
 * Invariant configuration: parsing and validation.
 *
 * A config file (`.patchback.yml`) lists the security invariants a repository
 * must keep. Each invariant names a sink (a dangerous call, a dynamic-key
 * assignment, or a comparison of secrets) and the guard that must protect it.
 */

export class ConfigError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ConfigError';
  }
}

export const SEVERITIES = ['low', 'medium', 'high', 'critical'];

const INVARIANT_KEYS = new Set(['id', 'title', 'cwe', 'severity', 'origin', 'files', 'sink', 'guard', 'message']);
const SINK_KEYS = new Set(['call', 'args', 'assign', 'compare']);
const GUARD_KEYS = new Set(['check', 'sanitize', 'keyCheck', 'use']);
const ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;
const CWE_RE = /^CWE-\d+$/;
const NAME_RE = /^[A-Za-z_$][\w$]*$/;
const MODULE_PART_RE = /^[A-Za-z_$@][\w$@/:.-]*$/;

/** Parse YAML or JSON config text into a validated config object. */
export function parseConfig(text, { filename = '.patchback.yml' } = {}) {
  let raw;
  try {
    raw = /\.json$/i.test(filename) ? JSON.parse(text) : parseYaml(text);
  } catch (error) {
    throw new ConfigError(`${filename}: ${firstLine(error.message)}`);
  }
  return normalizeConfig(raw, filename);
}

/** Validate an already-parsed config object. */
export function normalizeConfig(raw, filename = 'config') {
  if (!isPlainObject(raw)) {
    throw new ConfigError(`${filename}: expected a mapping with an "invariants" list.`);
  }
  for (const key of Object.keys(raw)) {
    if (!['version', 'ignore', 'invariants'].includes(key)) {
      throw new ConfigError(`${filename}: unknown top-level key "${key}".`);
    }
  }
  if (raw.version !== undefined && raw.version !== 1) {
    throw new ConfigError(`${filename}: unsupported version ${JSON.stringify(raw.version)} (only 1 is supported).`);
  }
  if (!Array.isArray(raw.invariants) || raw.invariants.length === 0) {
    throw new ConfigError(`${filename}: "invariants" must be a non-empty list.`);
  }
  const ids = new Set();
  const invariants = raw.invariants.map((inv, index) => normalizeInvariant(inv, index, filename, ids));
  const ignore = stringList(raw.ignore, `${filename}: "ignore"`);
  return { version: 1, ignore, invariants };
}

function normalizeInvariant(inv, index, filename, ids) {
  const where = `${filename}: invariants[${index}]`;
  if (!isPlainObject(inv)) throw new ConfigError(`${where} must be a mapping.`);
  for (const key of Object.keys(inv)) {
    if (!INVARIANT_KEYS.has(key)) throw new ConfigError(`${where}: unknown key "${key}".`);
  }

  if (typeof inv.id !== 'string' || !ID_RE.test(inv.id)) {
    throw new ConfigError(`${where}: "id" is required and may contain only letters, digits, ".", "_" and "-".`);
  }
  if (ids.has(inv.id)) throw new ConfigError(`${where}: duplicate id "${inv.id}".`);
  ids.add(inv.id);
  const at = `${filename}: invariant ${inv.id}`;

  if (inv.title !== undefined && typeof inv.title !== 'string') throw new ConfigError(`${at}: "title" must be text.`);
  if (inv.cwe !== undefined && (typeof inv.cwe !== 'string' || !CWE_RE.test(inv.cwe))) {
    throw new ConfigError(`${at}: "cwe" must look like CWE-22.`);
  }
  const severity = inv.severity ?? 'high';
  if (!SEVERITIES.includes(severity)) {
    throw new ConfigError(`${at}: "severity" must be one of ${SEVERITIES.join(', ')}.`);
  }
  for (const key of ['origin', 'message']) {
    if (inv[key] !== undefined && typeof inv[key] !== 'string') throw new ConfigError(`${at}: "${key}" must be text.`);
  }

  const sink = normalizeSink(inv.sink, at);
  const guard = normalizeGuard(inv.guard, sink, at);

  return {
    id: inv.id,
    title: inv.title ?? inv.id,
    cwe: inv.cwe ?? null,
    severity,
    origin: inv.origin ?? null,
    message: inv.message ?? null,
    files: stringList(inv.files, `${at}: "files"`),
    sink,
    guard,
  };
}

function normalizeSink(sink, at) {
  if (!isPlainObject(sink)) throw new ConfigError(`${at}: "sink" is required.`);
  for (const key of Object.keys(sink)) {
    if (!SINK_KEYS.has(key)) throw new ConfigError(`${at}: unknown sink key "${key}".`);
  }
  const kinds = ['call', 'assign', 'compare'].filter((k) => sink[k] !== undefined);
  if (kinds.length !== 1) {
    throw new ConfigError(`${at}: "sink" needs exactly one of "call", "assign" or "compare".`);
  }

  if (sink.call !== undefined) {
    const patterns = Array.isArray(sink.call) ? sink.call : [sink.call];
    if (patterns.length === 0) throw new ConfigError(`${at}: "sink.call" must name at least one function.`);
    const args = sink.args ?? [0];
    if (!Array.isArray(args) || args.length === 0 || !args.every((n) => Number.isInteger(n) && n >= 0)) {
      throw new ConfigError(`${at}: "sink.args" must be a list of argument positions, starting at 0.`);
    }
    return { kind: 'call', patterns: patterns.map((p) => parseCallPattern(p, at)), args: [...new Set(args)] };
  }

  if (sink.args !== undefined) throw new ConfigError(`${at}: "sink.args" only applies to "call" sinks.`);

  if (sink.assign !== undefined) {
    if (sink.assign !== 'dynamic-key') {
      throw new ConfigError(`${at}: "sink.assign" supports only "dynamic-key".`);
    }
    return { kind: 'assign', mode: 'dynamic-key' };
  }

  if (typeof sink.compare !== 'string' || sink.compare.trim() === '') {
    throw new ConfigError(`${at}: "sink.compare" must be a regular expression for secret names.`);
  }
  let regex;
  try {
    regex = new RegExp(sink.compare, 'i');
  } catch (error) {
    throw new ConfigError(`${at}: "sink.compare" is not a valid regular expression (${error.message}).`);
  }
  return { kind: 'compare', source: sink.compare, regex };
}

/**
 * Call patterns:
 *   "*.sendFile"          any method called sendFile
 *   "child_process.exec"  exec from the child_process module (import, require
 *                         or namespace), or a call written literally that way
 *   "res.sendFile"        a call written literally as res.sendFile(...)
 *   "eval"                the global function eval
 */
export function parseCallPattern(pattern, at = 'pattern') {
  if (typeof pattern !== 'string' || pattern.trim() === '') {
    throw new ConfigError(`${at}: call patterns must be non-empty text.`);
  }
  const text = pattern.trim();
  if (text.startsWith('*.')) {
    const name = text.slice(2);
    if (!NAME_RE.test(name)) throw new ConfigError(`${at}: invalid call pattern "${text}".`);
    return { kind: 'method', name, text };
  }
  const dot = text.lastIndexOf('.');
  if (dot === -1) {
    if (!NAME_RE.test(text)) throw new ConfigError(`${at}: invalid call pattern "${text}".`);
    return { kind: 'global', name: text, text };
  }
  const object = text.slice(0, dot);
  const name = text.slice(dot + 1);
  if (!NAME_RE.test(name) || !MODULE_PART_RE.test(object)) {
    throw new ConfigError(`${at}: invalid call pattern "${text}".`);
  }
  return { kind: 'qualified', object, name, text };
}

function normalizeGuard(guard, sink, at) {
  if (guard === undefined && sink.kind === 'compare') return { check: [], sanitize: [], keyCheck: [], use: null };
  if (!isPlainObject(guard)) throw new ConfigError(`${at}: "guard" is required.`);
  for (const key of Object.keys(guard)) {
    if (!GUARD_KEYS.has(key)) throw new ConfigError(`${at}: unknown guard key "${key}".`);
  }
  const check = nameList(guard.check, `${at}: "guard.check"`);
  const sanitize = nameList(guard.sanitize, `${at}: "guard.sanitize"`);
  const keyCheck = stringList(guard.keyCheck, `${at}: "guard.keyCheck"`);
  if (guard.use !== undefined && typeof guard.use !== 'string') throw new ConfigError(`${at}: "guard.use" must be text.`);

  if (sink.kind === 'call' && check.length === 0 && sanitize.length === 0) {
    throw new ConfigError(`${at}: a call sink needs "guard.check" or "guard.sanitize".`);
  }
  if (sink.kind === 'call' && keyCheck.length > 0) {
    throw new ConfigError(`${at}: "guard.keyCheck" only applies to "assign" sinks.`);
  }
  if (sink.kind === 'assign' && keyCheck.length === 0 && check.length === 0) {
    throw new ConfigError(`${at}: an assign sink needs "guard.keyCheck" or "guard.check".`);
  }
  return { check, sanitize, keyCheck, use: guard.use ?? null };
}

function nameList(value, label) {
  const list = stringList(value, label);
  for (const name of list) {
    if (!NAME_RE.test(name)) throw new ConfigError(`${label}: "${name}" is not a function or method name.`);
  }
  return list;
}

function stringList(value, label) {
  if (value === undefined || value === null) return [];
  const list = Array.isArray(value) ? value : [value];
  if (!list.every((item) => typeof item === 'string' && item.trim() !== '')) {
    throw new ConfigError(`${label} must be text or a list of text.`);
  }
  return list.map((item) => item.trim());
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function firstLine(text) {
  return String(text).split('\n')[0];
}
