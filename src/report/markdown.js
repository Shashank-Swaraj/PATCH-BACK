import { plural } from './plural.js';

/**
 * Markdown summary for a GitHub job summary or a pull request comment.
 * @param {object} report From summarize().
 */
export function toMarkdown(report) {
  const { stats } = report;
  const out = [];
  const headline =
    report.verdict === 'pass'
      ? `## PATCHBACK: passed`
      : `## PATCHBACK: ${plural(stats.blocking, 'blocking violation')}`;
  out.push(headline, '');
  out.push(
    `${plural(stats.sinksChecked, 'sink')} checked in ${plural(stats.files, 'file')} against ${plural(report.invariants.length, 'invariant')}` +
      (report.mode === 'check' && report.base ? ` (changes since \`${report.base}\`)` : '') +
      '.',
  );
  for (const notice of report.notices) out.push('', `> ${escapeCell(notice)}`);

  if (report.findings.length > 0) {
    out.push('', '| | File | Invariant | Problem |', '| --- | --- | --- | --- |');
    for (const f of report.findings) {
      const mark = f.blocking ? 'Blocking' : 'Existing';
      out.push(
        `| ${mark} | \`${escapeCell(f.file)}:${f.line}\` | **${escapeCell(f.invariantId)}** ${escapeCell(f.title)}${f.cwe ? ` (${f.cwe})` : ''} | ${escapeCell(f.message)} |`,
      );
    }
    const traced = report.findings.filter((f) => f.trace.length > 0);
    if (traced.length > 0) {
      out.push('', '<details><summary>How each value reached the sink</summary>', '');
      for (const f of traced) {
        out.push(`**\`${escapeCell(f.file)}:${f.line}\`** ${escapeCell(f.invariantId)}`, '');
        for (const step of f.trace) out.push(`- ${escapeCell(step)}`);
        out.push('');
      }
      out.push('</details>');
    }
  }

  if (report.errors.length > 0) {
    out.push('', '**Files that could not be checked:**', '');
    for (const e of report.errors) out.push(`- \`${escapeCell(e.file)}:${e.line}\` ${escapeCell(e.message)}`);
  }
  return `${out.join('\n')}\n`;
}

function escapeCell(text) {
  return String(text).replace(/\|/g, '\\|').replace(/\r?\n/g, ' ').replace(/</g, '&lt;');
}
