import fs from 'node:fs';
import path from 'node:path';
import picomatch from 'picomatch';
import { SOURCE_EXTENSIONS } from '../parse.js';

const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', 'coverage', '.next', 'out', 'vendor', '.turbo', '.cache']);
/** Files above this size are skipped (usually bundles or generated code). */
export const MAX_FILE_BYTES = 1024 * 1024;

export function isSourceFile(file) {
  return SOURCE_EXTENSIONS.includes(path.extname(file).toLowerCase());
}

export function toPosix(file) {
  return file.split(path.sep).join('/');
}

/**
 * List source files under the given paths, relative to `cwd`, in a stable order.
 * Symbolic links are not followed.
 */
export function findSourceFiles(paths, { cwd = process.cwd() } = {}) {
  const found = new Set();
  const visit = (absolute) => {
    let stat;
    try {
      stat = fs.lstatSync(absolute);
    } catch {
      throw new Error(`Path not found: ${toPosix(path.relative(cwd, absolute)) || absolute}`);
    }
    if (stat.isSymbolicLink()) return;
    if (stat.isDirectory()) {
      for (const entry of fs.readdirSync(absolute)) {
        if (SKIP_DIRS.has(entry)) continue;
        visit(path.join(absolute, entry));
      }
    } else if (stat.isFile() && isSourceFile(absolute)) {
      found.add(toPosix(path.relative(cwd, absolute)));
    }
  };
  for (const p of paths.length ? paths : ['.']) visit(path.resolve(cwd, p));
  return [...found].sort();
}

/**
 * Which invariants apply to a file: none if the file matches `ignore`;
 * otherwise each invariant whose `files` globs match (or that has none).
 */
export function invariantsFor(file, config) {
  const posix = toPosix(file);
  if (config.ignore.length && picomatch(config.ignore, { dot: true })(posix)) return [];
  return config.invariants.filter((inv) => inv.files.length === 0 || picomatch(inv.files, { dot: true })(posix));
}
