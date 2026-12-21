import { useMemo } from 'react';
import { runBenchmark } from '@benchmark/score.js';
import { REPO_URL } from '../lib/links.js';

const OUTCOME = {
  TP: { label: 'Caught', className: 'ok' },
  TN: { label: 'Passed', className: 'ok' },
  FP: { label: 'False alarm', className: 'miss' },
  FN: { label: 'Missed', className: 'miss' },
};

const pct = (x) => `${(x * 100).toFixed(1)}%`;

export default function Benchmark({ onOpen }) {
  // Runs the real engine on every case, in this browser, each time the page opens.
  const { rows, metrics } = useMemo(() => runBenchmark(), []);

  return (
    <div className="page">
      <section className="intro">
        <h1>Benchmark</h1>
        <p>
          {metrics.cases} hand-written cases, each judged by a person as vulnerable or safe. The numbers below are
          computed live by running the engine in your browser. Cases PATCHBACK gets wrong stay in the set and count
          against it.
        </p>
      </section>

      <div className="tiles">
        <div className="tile">
          <span className="tile-value">{pct(metrics.precision)}</span>
          <span className="tile-label">Precision</span>
          <span className="tile-note">flagged cases that were really vulnerable</span>
        </div>
        <div className="tile">
          <span className="tile-value">{pct(metrics.recall)}</span>
          <span className="tile-label">Recall</span>
          <span className="tile-note">vulnerable cases that were flagged</span>
        </div>
        <div className="tile">
          <span className="tile-value">{pct(metrics.falsePositiveRate)}</span>
          <span className="tile-label">False-positive rate</span>
          <span className="tile-note">safe cases flagged by mistake</span>
        </div>
        <div className="tile">
          <span className="tile-value">{metrics.medianMs} ms</span>
          <span className="tile-label">Median time per file</span>
          <span className="tile-note">parsing and analysis, this browser</span>
        </div>
      </div>

      <p className="caveat">
        A synthetic corpus shows what the analysis handles; it is not a measurement on real-world code. The cases live
        in <a href={`${REPO_URL}/blob/main/benchmark/corpus.js`}>benchmark/corpus.js</a>.
      </p>

      <div className="table-wrap">
        <table className="bench-table">
          <thead>
            <tr>
              <th scope="col">Case</th>
              <th scope="col">Scenario</th>
              <th scope="col">Truth</th>
              <th scope="col">Result</th>
              <th scope="col">
                <span className="visually-hidden">Open</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr key={row.id}>
                <td className="mono">{row.id}</td>
                <td>
                  {row.title}
                  {row.limitation && <span className="row-note">{row.limitation}</span>}
                </td>
                <td>{row.truth}</td>
                <td>
                  <span className={`outcome outcome-${OUTCOME[row.outcome].className}`}>{OUTCOME[row.outcome].label}</span>
                </td>
                <td>
                  <button type="button" className="button-link" onClick={() => onOpen(row)}>
                    Open
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
