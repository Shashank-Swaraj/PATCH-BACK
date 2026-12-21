import { useDeferredValue, useEffect, useMemo, useState } from 'react';
import { STARTER_CONFIG } from '@engine';
import CodeEditor from '../components/CodeEditor.jsx';
import Results, { Verdict } from '../components/Results.jsx';
import { CATEGORIES, DEFAULT_EXAMPLE, EXAMPLES, FILE_TYPES, runAnalysis } from '../lib/analysis.js';
import { DOCS_URL } from '../lib/links.js';

const STORAGE_KEY = 'patchback.playground.v1';

function loadSaved() {
  try {
    const saved = JSON.parse(localStorage.getItem(STORAGE_KEY) ?? 'null');
    if (saved && typeof saved.code === 'string' && typeof saved.configText === 'string') return saved;
  } catch {
    // Ignore unreadable storage; start from the default example.
  }
  return null;
}

function stateFor(example) {
  return { exampleId: example.id, code: example.code, filename: example.filename, configText: STARTER_CONFIG };
}

export default function Playground({ caseToOpen, onCaseOpened }) {
  const [state, setState] = useState(() => loadSaved() ?? stateFor(DEFAULT_EXAMPLE));
  const [tab, setTab] = useState('findings');
  const [focus, setFocus] = useState(null);
  const { code, filename, configText, exampleId } = state;

  useEffect(() => {
    if (!caseToOpen) return;
    const example = EXAMPLES.find((e) => e.id === caseToOpen.id);
    if (example) setState(stateFor(example));
    setTab('findings');
    onCaseOpened();
  }, [caseToOpen, onCaseOpened]);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(state));
    } catch {
      // Storage may be full or blocked; the playground still works.
    }
  }, [state]);

  const deferredCode = useDeferredValue(code);
  const deferredConfig = useDeferredValue(configText);
  const { report, configError } = useMemo(
    () => runAnalysis(deferredCode, deferredConfig, filename),
    [deferredCode, deferredConfig, filename],
  );

  const diagnostics = useMemo(() => {
    if (!report) return [];
    return [
      ...report.errors.map((e) => ({ ...e, severity: 'error' })),
      ...report.findings.map((f) => ({
        ...f,
        severity: f.severity === 'low' || f.severity === 'medium' ? 'warning' : 'error',
        message: [`${f.invariantId}: ${f.message}`, ...f.trace.map((s) => `- ${s}`)].join('\n'),
      })),
    ];
  }, [report]);

  const example = EXAMPLES.find((e) => e.id === exampleId) ?? null;
  const edited = !example || code !== example.code;
  const update = (patch) => setState((s) => ({ ...s, ...patch }));
  const chooseExample = (id) => {
    const next = EXAMPLES.find((e) => e.id === id);
    if (next) setState((s) => ({ ...stateFor(next), configText: s.configText }));
  };

  return (
    <div className="page playground">
      <section className="intro">
        <h1>Catch pull requests that undo security fixes</h1>
        <p>
          Every security fix leaves a guard behind: a path check, an escape call, a key filter. PATCHBACK records those
          guards as invariants and fails the pull request that removes or bypasses one. Edit the code below and watch the
          verdict change. Everything runs in your browser.
        </p>
      </section>

      <div className="toolbar">
        <label className="field">
          <span>Example</span>
          <select value={example ? exampleId : ''} onChange={(e) => chooseExample(e.target.value)}>
            {!example && <option value="">Your code</option>}
            {CATEGORIES.map((cat) => (
              <optgroup key={cat.invariant} label={cat.label}>
                {EXAMPLES.filter((e) => e.invariant === cat.invariant).map((e) => (
                  <option key={e.id} value={e.id}>
                    {e.title}
                    {e.limitation ? ' (known limitation)' : ''}
                  </option>
                ))}
              </optgroup>
            ))}
          </select>
        </label>
        <label className="field field-small">
          <span>Language</span>
          <select value={filename} onChange={(e) => update({ filename: e.target.value })}>
            {FILE_TYPES.map((t) => (
              <option key={t.value} value={t.value}>
                {t.label}
              </option>
            ))}
          </select>
        </label>
        <button type="button" className="button-ghost" onClick={() => setState(stateFor(example ?? DEFAULT_EXAMPLE))}>
          Reset
        </button>
      </div>

      {example?.limitation && (
        <p className="limitation-note">
          <strong>Known limitation.</strong> {example.limitation} The benchmark counts this case against PATCHBACK.
        </p>
      )}

      <div className="workspace">
        <section className="pane pane-code" aria-label="Code under review">
          <div className="pane-head">
            <span className="file-name">
              {filename}
              {edited && <span className="edited-tag">edited</span>}
            </span>
            <span className="pane-hint">pull request code</span>
          </div>
          <div className="pane-body">
            <CodeEditor
              value={code}
              onChange={(value) => update({ code: value })}
              language={filename.endsWith('.ts') ? 'ts' : 'js'}
              diagnostics={diagnostics}
              focus={focus}
              label="Code under review"
            />
          </div>
        </section>

        <section className="pane" aria-label="Results">
          <div className="tabs" role="tablist">
            <button type="button" role="tab" aria-selected={tab === 'findings'} onClick={() => setTab('findings')}>
              Findings
              {report && report.findings.length + report.errors.length > 0 && (
                <span className="tab-count">{report.findings.length + report.errors.length}</span>
              )}
            </button>
            <button type="button" role="tab" aria-selected={tab === 'invariants'} onClick={() => setTab('invariants')}>
              Invariants{configError && <span className="tab-count tab-count-error">!</span>}
            </button>
          </div>
          <div className="pane-body pane-scroll" role="tabpanel">
            {tab === 'findings' ? (
              <>
                <Verdict report={report} configError={configError} />
                <Results report={report} onSelect={(f) => setFocus({ line: f.line, column: f.column, nonce: Math.random() })} />
              </>
            ) : (
              <div className="config-editor">
                {configError ? (
                  <p className="config-error" role="alert">
                    {configError}
                  </p>
                ) : (
                  <p className="config-help">
                    The rules your repository keeps. Edit them to see how the verdict changes.{' '}
                    <a href={DOCS_URL}>Invariant reference</a>
                  </p>
                )}
                <CodeEditor
                  value={configText}
                  onChange={(value) => update({ configText: value })}
                  language="yaml"
                  label="Invariant configuration"
                  minHeight="360px"
                />
                <button type="button" className="button-ghost" onClick={() => update({ configText: STARTER_CONFIG })}>
                  Restore starter invariants
                </button>
              </div>
            )}
          </div>
        </section>
      </div>
    </div>
  );
}
