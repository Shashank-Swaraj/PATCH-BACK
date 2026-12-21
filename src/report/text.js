import { plural } from './plural.js';

/**
 * Human-readable terminal output.
 *
 * @param {object} report From summarize().
 * @param {{ color?: boolean }} [options]
 */
export function toText(report, { color = false } = {}) {
  const c = palette(color);
  const out = [];
  const { stats } = report;
  const base = report.mode === 'check' && report.base ? ` against ${report.base}` : '';
  out.push(
    c.bold(`PATCHBACK ${report.tool.version}`) +
      c.dim(
        ` · ${report.mode}${base} · ${plural(report.invariants.length, 'invariant')} · ${plural(stats.files, 'file')}` +
          ` · ${plural(stats.sinksChecked, 'sink')} checked · ${formatMs(stats.durationMs)}`,
      ),
  );
  for (const notice of report.notices) out.push(c.dim(`note: ${notice}`));

  const byFile = new Map();
  for (const item of [...report.errors.map((e) => ({ ...e, isError: true })), ...report.findings]) {
    if (!byFile.has(item.file)) byFile.set(item.file, []);
    byFile.get(item.file).push(item);
  }

  for (const [file, items] of byFile) {
    out.push('', c.underline(file));
    items.sort((a, b) => a.line - b.line || a.column - b.column);
    for (const item of items) {
      const where = `${item.line}:${item.column}`.padEnd(8);
      if (item.isError) {
        out.push(`  ${c.dim(where)}${c.red('error')}  ${item.message}`);
        continue;
      }
      const label = item.blocking ? c.red(item.severity.padEnd(8)) : c.yellow('existing');
      const cwe = item.cwe ? c.dim(` (${item.cwe})`) : '';
      out.push(`  ${c.dim(where)}${label}  ${c.bold(item.invariantId)}  ${item.title}${cwe}`);
      out.push(`          ${item.message}`);
      for (const step of item.trace) out.push(c.dim(`            - ${step}`));
    }
  }

  out.push('');
  const parts = [];
  parts.push(plural(stats.blocking, report.mode === 'check' ? 'new violation' : 'violation'));
  if (stats.existing) parts.push(`${stats.existing} already at base${report.strict ? '' : ' (not blocking)'}`);
  if (report.errors.length) parts.push(plural(report.errors.length, 'file error'));
  out.push(report.verdict === 'pass' ? c.green(`PASS  ${parts.join(', ')}`) : c.red(c.bold(`FAIL  ${parts.join(', ')}`)));
  return `${out.join('\n')}\n`;
}


function formatMs(ms) {
  return ms >= 1000 ? `${(ms / 1000).toFixed(2)} s` : `${Math.round(ms)} ms`;
}

function palette(enabled) {
  const wrap = (open, close) => (text) => (enabled ? `\u001b[${open}m${text}\u001b[${close}m` : String(text));
  return {
    bold: wrap(1, 22),
    dim: wrap(2, 22),
    underline: wrap(4, 24),
    red: wrap(31, 39),
    green: wrap(32, 39),
    yellow: wrap(33, 39),
  };
}
