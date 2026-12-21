import fs from 'node:fs';
import path from 'node:path';
import { analyzeSource } from '../analyze.js';
import { parseConfig } from '../config.js';
import { summarize } from '../report/summary.js';
import { findSourceFiles, invariantsFor, isSourceFile, MAX_FILE_BYTES, toPosix } from './files.js';
import { changedFiles, mergeBase, repositoryRoot, showFile } from './git.js';

export const DEFAULT_CONFIG = '.patchback.yml';

/** Read and validate a config file. Throws ConfigError or a file error. */
export function loadConfig(configPath, { cwd = process.cwd() } = {}) {
  const absolute = path.resolve(cwd, configPath);
  let text;
  try {
    text = fs.readFileSync(absolute, 'utf8');
  } catch {
    throw new Error(`Config file not found: ${configPath}. Run "patchback init" to create one.`);
  }
  return parseConfig(text, { filename: configPath });
}

function analyzeFile(code, file, config) {
  const invariants = invariantsFor(file, config);
  return analyzeSource(code, { invariants }, { filename: file });
}

/** Check every source file under `paths`. */
export function runScan({ paths = [], configPath = DEFAULT_CONFIG, cwd = process.cwd() } = {}) {
  const config = loadConfig(configPath, { cwd });
  const notices = [];
  const results = [];
  for (const file of findSourceFiles(paths, { cwd })) {
    if (invariantsFor(file, config).length === 0) continue;
    const absolute = path.resolve(cwd, file);
    if (fs.statSync(absolute).size > MAX_FILE_BYTES) {
      notices.push(`Skipped ${file}: larger than 1 MB.`);
      continue;
    }
    results.push(analyzeFile(fs.readFileSync(absolute, 'utf8'), file, config));
  }
  return summarize(results, { config, mode: 'scan', notices });
}

/**
 * Check only files changed since `base`. A finding is "new" unless the same
 * finding already existed in that file at the merge base. Only new findings
 * fail the check, unless `strict` is set.
 *
 * Invariants are read from the merge base by default, so a pull request
 * cannot switch off the rule that would block it.
 */
export function runCheck({ base, configPath = DEFAULT_CONFIG, cwd = process.cwd(), strict = false, configFrom = 'base' } = {}) {
  if (!base) throw new Error('check needs --base <revision>, for example --base origin/main.');
  const root = repositoryRoot(cwd);
  const baseRevision = mergeBase(base, root);
  const shortBase = baseRevision.slice(0, 12);
  const notices = [];
  const configRel = toPosix(path.relative(root, path.resolve(cwd, configPath)));

  let config;
  const baseConfigText = configFrom === 'base' ? showFile(baseRevision, configRel, root) : null;
  if (baseConfigText !== null) {
    config = parseConfig(baseConfigText, { filename: `${configRel} (at ${shortBase})` });
  } else {
    config = loadConfig(configPath, { cwd });
    if (configFrom === 'base') notices.push(`${configRel} does not exist at the base revision; using the working-tree copy.`);
  }

  const changes = changedFiles(baseRevision, root);
  if (baseConfigText !== null && changes.some((c) => c.path === configRel || c.oldPath === configRel)) {
    notices.push(`This change edits ${configRel}. The base version was used; the edits apply after merge.`);
  }

  const results = [];
  for (const change of changes) {
    if (!isSourceFile(change.path) || invariantsFor(change.path, config).length === 0) continue;
    const absolute = path.join(root, change.path);
    if (!fs.existsSync(absolute)) continue;
    if (fs.statSync(absolute).size > MAX_FILE_BYTES) {
      notices.push(`Skipped ${change.path}: larger than 1 MB.`);
      continue;
    }
    const head = analyzeFile(fs.readFileSync(absolute, 'utf8'), change.path, config);
    const baseText = change.oldPath ? showFile(baseRevision, change.oldPath, root) : null;
    const before = baseText === null ? null : analyzeFile(baseText, change.path, config);
    head.statuses = markExisting(head.findings, before?.findings ?? []);
    results.push(head);
  }
  return summarize(results, { config, mode: 'check', strict, base: shortBase, notices });
}

/** Match findings by fingerprint, so moved lines still count as the same finding. */
export function markExisting(findings, baseFindings) {
  const remaining = new Map();
  for (const f of baseFindings) remaining.set(f.fingerprint, (remaining.get(f.fingerprint) ?? 0) + 1);
  return findings.map((f) => {
    const count = remaining.get(f.fingerprint) ?? 0;
    if (count > 0) {
      remaining.set(f.fingerprint, count - 1);
      return 'existing';
    }
    return 'new';
  });
}
