/**
 * PATCHBACK engine. Works in Node.js and in the browser: nothing here touches
 * the file system or git. See src/node/ for the command-line side.
 */
export { analyzeSource } from './analyze.js';
export { parseConfig, normalizeConfig, parseCallPattern, ConfigError, SEVERITIES } from './config.js';
export { SOURCE_EXTENSIONS } from './parse.js';
export { STARTER_CONFIG } from './templates.js';
export { toText } from './report/text.js';
export { toJson } from './report/json.js';
export { toSarif } from './report/sarif.js';
export { toGithub } from './report/github.js';
export { toMarkdown } from './report/markdown.js';
export { summarize } from './report/summary.js';
