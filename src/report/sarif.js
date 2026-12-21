const DOCS = 'https://github.com/Shashank-Swaraj/PATCH-BACK/blob/main/docs/invariants.md';
const LEVEL = { critical: 'error', high: 'error', medium: 'warning', low: 'note' };
/** GitHub code scanning reads this to rank alerts (critical >= 9.0, high >= 7.0, medium >= 4.0). */
const SECURITY_SEVERITY = { critical: '9.5', high: '8.0', medium: '5.5', low: '3.0' };

/**
 * SARIF 2.1.0 output, for GitHub code scanning and other SARIF viewers.
 * @param {object} report From summarize().
 */
export function toSarif(report) {
  const ruleIndex = new Map(report.invariants.map((inv, index) => [inv.id, index]));
  const rules = report.invariants.map((inv) => ({
    id: inv.id,
    name: inv.id.replace(/[^A-Za-z0-9]/g, ''),
    shortDescription: { text: inv.title },
    fullDescription: { text: inv.origin ? `${inv.title}. Origin: ${inv.origin}.` : inv.title },
    helpUri: DOCS,
    help: { text: `This invariant protects a past security fix: ${inv.title}. Restore the guard, or update the invariant if the fix moved.` },
    defaultConfiguration: { level: LEVEL[inv.severity] },
    properties: {
      tags: ['security', ...(inv.cwe ? [`external/cwe/${inv.cwe.toLowerCase()}`] : [])],
      'security-severity': SECURITY_SEVERITY[inv.severity],
      precision: 'high',
    },
  }));

  const results = report.findings.map((f) => ({
    ruleId: f.invariantId,
    ruleIndex: ruleIndex.get(f.invariantId),
    level: f.blocking ? LEVEL[f.severity] : 'note',
    message: { text: [f.message, ...f.trace.map((step) => `- ${step}`)].join('\n') },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: encodeUri(f.file), uriBaseId: '%SRCROOT%' },
          region: { startLine: f.line, startColumn: f.column, endLine: f.endLine, endColumn: f.endColumn },
        },
      },
    ],
    partialFingerprints: { 'patchback/v1': fnv1a(`${f.file}|${f.fingerprint}`) },
    ...(report.mode === 'check' ? { baselineState: f.status === 'existing' ? 'unchanged' : 'new' } : {}),
  }));

  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'PATCHBACK',
            version: report.tool.version,
            semanticVersion: report.tool.version,
            informationUri: 'https://github.com/Shashank-Swaraj/PATCH-BACK',
            rules,
          },
        },
        originalUriBaseIds: { '%SRCROOT%': { uri: './' } },
        invocations: [
          {
            executionSuccessful: report.errors.length === 0,
            toolExecutionNotifications: report.errors.map((e) => ({
              level: 'error',
              message: { text: e.message },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: encodeUri(e.file), uriBaseId: '%SRCROOT%' },
                    region: { startLine: e.line, startColumn: e.column },
                  },
                },
              ],
            })),
          },
        ],
        results,
      },
    ],
  };
  return `${JSON.stringify(sarif, null, 2)}\n`;
}

function encodeUri(file) {
  return file.split('/').map(encodeURIComponent).join('/');
}

/** Small, dependency-free hash for stable result fingerprints. */
export function fnv1a(text) {
  let hash = 0x811c9dc5;
  for (let i = 0; i < text.length; i += 1) {
    hash ^= text.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash.toString(16).padStart(8, '0');
}
