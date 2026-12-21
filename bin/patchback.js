#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { ConfigError } from '../src/config.js';
import { STARTER_CONFIG } from '../src/templates.js';
import { VERSION } from '../src/version.js';
import { toText } from '../src/report/text.js';
import { toJson } from '../src/report/json.js';
import { toSarif } from '../src/report/sarif.js';
import { toGithub } from '../src/report/github.js';
import { toMarkdown } from '../src/report/markdown.js';
import { DEFAULT_CONFIG, runCheck, runScan } from '../src/node/run.js';

const HELP = `PATCHBACK ${VERSION}: stop pull requests from undoing past security fixes.

Usage
  patchback scan [paths...]        Check every source file under the paths (default: .)
  patchback check --base <rev>     Check files changed since <rev>; fail on new violations
  patchback init                   Write a starter ${DEFAULT_CONFIG}

Options
  -c, --config <file>    Invariant file (default: ${DEFAULT_CONFIG})
  -f, --format <name>    text, json, sarif, github or markdown (default: text)
  -o, --output <file>    Write the report to a file instead of standard output
      --sarif <file>     Also write a SARIF report (for GitHub code scanning)
      --strict           check: also fail on violations that already existed at <rev>
      --config-from <x>  check: read invariants from "base" (default) or "head"
      --force            init: overwrite an existing config
      --no-color         Plain text output
  -h, --help             Show this help
  -v, --version          Show the version

Exit codes
  0  no blocking violations
  1  blocking violations, or files that could not be parsed
  2  usage or configuration error

Docs: https://github.com/Shashank-Swaraj/PATCH-BACK#readme`;

const FORMATS = { text: null, json: toJson, sarif: toSarif, github: toGithub, markdown: toMarkdown };

function main(argv) {
  let parsed;
  try {
    parsed = parseArgs({
      args: argv,
      allowPositionals: true,
      options: {
        config: { type: 'string', short: 'c', default: DEFAULT_CONFIG },
        format: { type: 'string', short: 'f', default: 'text' },
        output: { type: 'string', short: 'o' },
        sarif: { type: 'string' },
        base: { type: 'string' },
        strict: { type: 'boolean', default: false },
        'config-from': { type: 'string', default: 'base' },
        force: { type: 'boolean', default: false },
        'no-color': { type: 'boolean', default: false },
        help: { type: 'boolean', short: 'h', default: false },
        version: { type: 'boolean', short: 'v', default: false },
      },
    });
  } catch (error) {
    return usageError(error.message);
  }

  const { values, positionals } = parsed;
  if (values.version) {
    process.stdout.write(`${VERSION}\n`);
    return 0;
  }
  const [command, ...rest] = positionals;
  if (values.help || !command) {
    process.stdout.write(`${HELP}\n`);
    return values.help ? 0 : 2;
  }
  if (!Object.hasOwn(FORMATS, values.format)) return usageError(`Unknown format "${values.format}".`);
  if (!['base', 'head'].includes(values['config-from'])) return usageError('--config-from must be "base" or "head".');

  if (command === 'init') return init(values);

  let report;
  try {
    if (command === 'scan') {
      report = runScan({ paths: rest, configPath: values.config });
    } else if (command === 'check') {
      if (rest.length) return usageError('check takes no paths; it checks the files changed since --base.');
      report = runCheck({ base: values.base, configPath: values.config, strict: values.strict, configFrom: values['config-from'] });
    } else {
      return usageError(`Unknown command "${command}".`);
    }
  } catch (error) {
    process.stderr.write(`patchback: ${error.message}\n`);
    return 2;
  }

  const color = !values['no-color'] && !values.output && process.stdout.isTTY && !process.env.NO_COLOR;
  const render = FORMATS[values.format] ?? ((r) => toText(r, { color }));
  write(values.output, render(report));
  if (values.sarif) write(values.sarif, toSarif(report));
  if (process.env.GITHUB_STEP_SUMMARY && values.format === 'github') {
    fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, toMarkdown(report));
  }
  return report.verdict === 'pass' ? 0 : 1;
}

function init(values) {
  const target = path.resolve(values.config);
  if (fs.existsSync(target) && !values.force) {
    process.stderr.write(`patchback: ${values.config} already exists. Use --force to overwrite it.\n`);
    return 2;
  }
  fs.writeFileSync(target, STARTER_CONFIG);
  process.stdout.write(`Wrote ${values.config}. Edit each invariant to match a security fix in this repository.\n`);
  return 0;
}

function write(file, text) {
  if (file) {
    fs.mkdirSync(path.dirname(path.resolve(file)), { recursive: true });
    fs.writeFileSync(file, text);
  } else {
    process.stdout.write(text);
  }
}

function usageError(message) {
  process.stderr.write(`patchback: ${message}\nRun "patchback --help" for usage.\n`);
  return 2;
}

try {
  process.exitCode = main(process.argv.slice(2));
} catch (error) {
  const known = error instanceof ConfigError;
  process.stderr.write(`patchback: ${known ? error.message : error.stack}\n`);
  process.exitCode = 2;
}
