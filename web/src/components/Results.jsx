/** Renders inline `code` spans from engine messages without using innerHTML. */
export function Message({ text }) {
  const parts = text.split(/(`[^`]+`)/g);
  return parts.map((part, i) =>
    part.startsWith('`') && part.endsWith('`') && part.length > 1 ? <code key={i}>{part.slice(1, -1)}</code> : part,
  );
}

export function Verdict({ report, configError }) {
  if (configError) {
    return (
      <div className="verdict verdict-error" role="status">
        <strong>Invariant file has an error</strong>
        <span>Fix it in the Invariants tab to run the check.</span>
      </div>
    );
  }
  if (!report) return null;
  const { stats } = report;
  if (report.errors.length) {
    return (
      <div className="verdict verdict-error" role="status">
        <strong>Could not parse this code</strong>
        <span>Unparseable files fail the gate, so a syntax error can never pass as safe.</span>
      </div>
    );
  }
  if (report.verdict === 'pass') {
    return (
      <div className="verdict verdict-pass" role="status">
        <strong>Pass: every protected sink is guarded</strong>
        <span>
          {stats.sinksChecked} sink{stats.sinksChecked === 1 ? '' : 's'} checked against {report.invariants.length} invariants
          in {stats.durationMs} ms.
        </span>
      </div>
    );
  }
  return (
    <div className="verdict verdict-fail" role="status">
      <strong>
        Blocked: {stats.blocking} violation{stats.blocking === 1 ? '' : 's'}
      </strong>
      <span>
        This change would undo a security fix. {stats.sinksChecked} sink{stats.sinksChecked === 1 ? '' : 's'} checked in{' '}
        {stats.durationMs} ms.
      </span>
    </div>
  );
}

export default function Results({ report, onSelect }) {
  if (!report) return null;
  return (
    <div className="results">
      {report.errors.map((e, i) => (
        <button key={`e${i}`} type="button" className="finding" onClick={() => onSelect(e)}>
          <div className="finding-head">
            <span className="badge badge-critical">error</span>
            <span className="finding-line">line {e.line}</span>
          </div>
          <p className="finding-message">{e.message}</p>
        </button>
      ))}
      {report.findings.map((f, i) => (
        <button key={`f${i}`} type="button" className="finding" onClick={() => onSelect(f)}>
          <div className="finding-head">
            <span className={`badge badge-${f.severity}`}>{f.severity}</span>
            <span className="finding-id">{f.invariantId}</span>
            {f.cwe && <span className="finding-cwe">{f.cwe}</span>}
            <span className="finding-line">line {f.line}</span>
          </div>
          <p className="finding-title">{f.title}</p>
          <p className="finding-message">
            <Message text={f.message} />
          </p>
          {f.trace.length > 0 && (
            <ol className="trace" aria-label="How the value reaches the sink">
              {f.trace.map((step, j) => (
                <li key={j}>
                  <Message text={step} />
                </li>
              ))}
            </ol>
          )}
        </button>
      ))}
      {report.findings.length === 0 && report.errors.length === 0 && (
        <p className="empty">No findings. Try removing a guard from the code to see the gate fail.</p>
      )}
    </div>
  );
}
