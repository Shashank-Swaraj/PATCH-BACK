import { analyzeSource, parseConfig, summarize } from '@engine';
import { corpus } from '@benchmark/corpus.js';

export const FILE_TYPES = [
  { value: 'server.js', label: 'JavaScript' },
  { value: 'server.ts', label: 'TypeScript' },
];

export const CATEGORIES = [
  { invariant: 'PB-PATH-001', label: 'Path traversal (CWE-22)' },
  { invariant: 'PB-CMD-001', label: 'Command injection (CWE-78)' },
  { invariant: 'PB-PROTO-001', label: 'Prototype pollution (CWE-1321)' },
  { invariant: 'PB-TIMING-001', label: 'Timing attack (CWE-208)' },
];

/** Benchmark cases double as playground examples. */
export const EXAMPLES = corpus.map((c) => ({
  id: c.id,
  invariant: c.invariant,
  title: c.title,
  truth: c.truth,
  limitation: c.limitation ?? null,
  filename: c.filename?.endsWith('.ts') ? 'server.ts' : 'server.js',
  code: `${c.code.trim()}\n`,
}));

export const DEFAULT_EXAMPLE = EXAMPLES.find((e) => e.id === 'path-01');

/**
 * Run the engine on the editor contents.
 * @returns {{ report: object|null, configError: string|null }}
 */
export function runAnalysis(code, configText, filename) {
  let config;
  try {
    config = parseConfig(configText, { filename: '.patchback.yml' });
  } catch (error) {
    return { report: null, configError: error.message };
  }
  const result = analyzeSource(code, config, { filename });
  return { report: summarize([result], { config }), configError: null };
}
