import { analyzeSource } from '../src/analyze.js';
import { parseConfig } from '../src/config.js';
import { STARTER_CONFIG } from '../src/templates.js';

export const starter = parseConfig(STARTER_CONFIG);

/** Analyze code against one starter invariant (or all of them). */
export function check(code, invariantId, filename = 'case.js') {
  const invariants = invariantId ? starter.invariants.filter((inv) => inv.id === invariantId) : starter.invariants;
  return analyzeSource(code, { invariants }, { filename });
}
