import { execFileSync } from 'node:child_process';

/** Run git without a shell, so revision names are never interpreted as shell text. */
function git(args, cwd, { allowFailure = false } = {}) {
  try {
    return execFileSync('git', args, {
      cwd,
      encoding: 'utf8',
      maxBuffer: 64 * 1024 * 1024,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch (error) {
    if (allowFailure) return null;
    const detail = String(error.stderr || error.message).trim().split('\n')[0];
    throw new Error(`git ${args[0]} failed: ${detail}`, { cause: error });
  }
}

/** Reject revisions that git could read as an option. */
export function assertRevision(revision) {
  if (typeof revision !== 'string' || revision === '' || revision.startsWith('-') || /[\s\0]/.test(revision)) {
    throw new Error(`Invalid revision: ${JSON.stringify(revision)}`);
  }
}

export function repositoryRoot(cwd) {
  return git(['rev-parse', '--show-toplevel'], cwd).trim();
}

export function mergeBase(base, cwd) {
  assertRevision(base);
  git(['rev-parse', '--verify', '--quiet', `${base}^{commit}`], cwd);
  const result = git(['merge-base', base, 'HEAD'], cwd, { allowFailure: true });
  if (!result) {
    throw new Error(`No common ancestor between ${base} and HEAD. In CI, check out with fetch-depth: 0.`);
  }
  return result.trim();
}

/**
 * Files changed between `revision` and the working tree, plus untracked files.
 * Paths are relative to the repository root.
 * @returns {{ status: 'A'|'M'|'R', path: string, oldPath: string|null }[]}
 */
export function changedFiles(revision, cwd) {
  assertRevision(revision);
  const out = git(['diff', '--name-status', '-z', '-M', '--diff-filter=AMR', revision, '--'], cwd);
  const parts = out.split('\0').filter(Boolean);
  const changes = [];
  for (let i = 0; i < parts.length; ) {
    const status = parts[i][0];
    if (status === 'R') {
      changes.push({ status: 'R', oldPath: parts[i + 1], path: parts[i + 2] });
      i += 3;
    } else {
      changes.push({ status, oldPath: status === 'A' ? null : parts[i + 1], path: parts[i + 1] });
      i += 2;
    }
  }
  const untracked = git(['ls-files', '--others', '--exclude-standard', '-z'], cwd).split('\0').filter(Boolean);
  for (const file of untracked) changes.push({ status: 'A', oldPath: null, path: file });
  return changes;
}

/** File content at a revision, or null if it does not exist there. */
export function showFile(revision, file, cwd) {
  assertRevision(revision);
  return git(['show', `${revision}:${file}`], cwd, { allowFailure: true });
}
