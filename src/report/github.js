import { plural } from './plural.js';

/**
 * GitHub Actions workflow commands: each finding becomes an annotation on the
 * pull request's "Files changed" tab.
 * https://docs.github.com/actions/reference/workflow-commands-for-github-actions
 */
export function toGithub(report) {
  const lines = [];
  for (const e of report.errors) {
    lines.push(command('error', { file: e.file, line: e.line, col: e.column, title: 'PATCHBACK: file could not be checked' }, e.message));
  }
  for (const f of report.findings) {
    const title = `PATCHBACK ${f.invariantId}: ${f.title}`;
    const body = [f.message, ...f.trace.map((step) => `- ${step}`)].join('\n');
    lines.push(
      command(
        f.blocking ? 'error' : 'warning',
        { file: f.file, line: f.line, col: f.column, endLine: f.endLine, endColumn: f.endColumn, title },
        f.blocking ? body : `Already present at the base revision. ${body}`,
      ),
    );
  }
  const { stats } = report;
  lines.push(
    report.verdict === 'pass'
      ? `PATCHBACK passed: ${plural(stats.sinksChecked, 'sink')} checked in ${plural(stats.files, 'file')}.`
      : `PATCHBACK failed: ${plural(stats.blocking, 'blocking violation')}, ${plural(report.errors.length, 'file error')}.`,
  );
  return `${lines.join('\n')}\n`;
}

function command(kind, properties, message) {
  const props = Object.entries(properties)
    .filter(([, value]) => value !== undefined && value !== null)
    .map(([key, value]) => `${key}=${escapeProperty(String(value))}`)
    .join(',');
  return `::${kind} ${props}::${escapeData(message)}`;
}

export function escapeData(text) {
  return text.replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
}

export function escapeProperty(text) {
  return escapeData(text).replace(/:/g, '%3A').replace(/,/g, '%2C');
}
