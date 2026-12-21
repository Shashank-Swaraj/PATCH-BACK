/** Machine-readable output: the full report as JSON. */
export function toJson(report) {
  return `${JSON.stringify(report, null, 2)}\n`;
}
