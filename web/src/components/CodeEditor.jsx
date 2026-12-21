import { useEffect, useMemo, useRef } from 'react';
import CodeMirror from '@uiw/react-codemirror';
import { javascript } from '@codemirror/lang-javascript';
import { yaml } from '@codemirror/lang-yaml';
import { lintGutter, setDiagnostics } from '@codemirror/lint';
import { Prec } from '@codemirror/state';
import { EditorView } from '@codemirror/view';

// Highest precedence so these colors win over the bundled dark theme.
const theme = Prec.highest(
  EditorView.theme(
    {
      '&': { backgroundColor: 'var(--editor-bg)', color: 'var(--text)', fontSize: '13px', height: '100%' },
      '.cm-content': { fontFamily: 'var(--mono)', caretColor: 'var(--accent)' },
      '.cm-gutters': { backgroundColor: 'var(--editor-bg)', color: 'var(--muted)', border: 'none' },
      '.cm-activeLine, .cm-activeLineGutter': { backgroundColor: 'rgba(148, 163, 184, 0.06)' },
      '&.cm-focused .cm-selectionBackground, .cm-selectionBackground': { backgroundColor: 'rgba(56, 189, 248, 0.22)' },
      '.cm-lintRange-error': { backgroundImage: 'none', textDecoration: 'underline wavy var(--danger)', textUnderlineOffset: '3px' },
      '.cm-lintRange-warning': { backgroundImage: 'none', textDecoration: 'underline wavy var(--warning)', textUnderlineOffset: '3px' },
      '.cm-tooltip': { backgroundColor: 'var(--panel-raised)', border: '1px solid var(--border)', color: 'var(--text)' },
      '.cm-diagnostic': { fontFamily: 'var(--sans)', maxWidth: '420px', whiteSpace: 'pre-wrap' },
    },
    { dark: true },
  ),
);

/** Convert 1-based line/column positions to document offsets, clamped to the document. */
function toOffset(doc, line, column) {
  const safeLine = Math.min(Math.max(line, 1), doc.lines);
  const info = doc.line(safeLine);
  return Math.min(info.from + Math.max(column - 1, 0), info.to);
}

function toCodeMirror(doc, diagnostics) {
  return diagnostics.map((d) => {
    const from = toOffset(doc, d.line, d.column);
    const to = Math.max(toOffset(doc, d.endLine ?? d.line, d.endColumn ?? d.column + 1), from);
    return { from, to, severity: d.severity, message: d.message };
  });
}

/**
 * CodeMirror editor that shows PATCHBACK findings as inline diagnostics.
 * `focus` ({ line, column, nonce }) moves the cursor to a finding.
 */
export default function CodeEditor({ value, onChange, language, diagnostics = [], focus, label, minHeight = '420px' }) {
  const viewRef = useRef(null);

  const extensions = useMemo(
    () => [
      language === 'yaml' ? yaml() : javascript({ jsx: true, typescript: language === 'ts' }),
      lintGutter(),
      theme,
      EditorView.contentAttributes.of({ 'aria-label': label }),
    ],
    [language, label],
  );

  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;
    view.dispatch(setDiagnostics(view.state, toCodeMirror(view.state.doc, diagnostics)));
  }, [diagnostics]);

  useEffect(() => {
    const view = viewRef.current;
    if (!view || !focus) return;
    const pos = toOffset(view.state.doc, focus.line, focus.column);
    view.dispatch({ selection: { anchor: pos }, effects: EditorView.scrollIntoView(pos, { y: 'center' }) });
    view.focus();
  }, [focus]);

  return (
    <CodeMirror
      value={value}
      onChange={onChange}
      extensions={extensions}
      theme="dark"
      minHeight={minHeight}
      height="100%"
      basicSetup={{ foldGutter: false, highlightActiveLineGutter: true, autocompletion: false }}
      onCreateEditor={(view) => {
        viewRef.current = view;
        view.dispatch(setDiagnostics(view.state, toCodeMirror(view.state.doc, diagnostics)));
      }}
    />
  );
}
