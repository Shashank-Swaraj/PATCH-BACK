import { DOCS_URL, REPO_URL } from '../lib/links.js';

const WORKFLOW = `name: PATCHBACK
on: pull_request
permissions:
  contents: read
  security-events: write   # only needed for the SARIF upload
jobs:
  patchback:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0
      - uses: Shashank-Swaraj/PATCH-BACK@v1`;

const INVARIANT = `- id: PB-PATH-001
  title: Served files must stay inside the public folder
  cwe: CWE-22
  origin: Path traversal fix in the download route
  sink:
    call: "*.sendFile"
  guard:
    check: [startsWith]`;

export default function HowItWorks() {
  return (
    <div className="page prose">
      <section className="intro">
        <h1>How it works</h1>
        <p>
          Dependency scanners watch version numbers and general-purpose analyzers look for known bug patterns. Neither
          remembers the specific checks <em>your</em> team added when it fixed a vulnerability. PATCHBACK does, and it
          blocks the pull request that quietly takes one away.
        </p>
      </section>

      <ol className="steps">
        <li>
          <h2>1. Record the fix as an invariant</h2>
          <p>
            When a security fix lands, add an entry to <code>.patchback.yml</code>: the dangerous call (the sink) and the
            check or sanitizer that now protects it (the guard).
          </p>
          <pre>
            <code>{INVARIANT}</code>
          </pre>
        </li>
        <li>
          <h2>2. Trace every value that reaches the sink</h2>
          <p>
            PATCHBACK parses the code with Babel and follows each argument back through variables and into every caller
            of a helper function in the same file. A guard counts only when it checks that same value, sits on every path
            to the sink, and stops execution when it fails. A comment, a check on another variable, or a check inside a
            branch that may not run does not count.
          </p>
        </li>
        <li>
          <h2>3. Fail the pull request, not the codebase</h2>
          <p>
            In CI, <code>patchback check --base &lt;branch&gt;</code> looks only at changed files and fails only on
            violations the change introduces. Findings appear as annotations on the diff and, optionally, as code-scanning
            alerts. Invariants are read from the base branch, so a pull request cannot delete the rule that blocks it.
          </p>
          <pre>
            <code>{WORKFLOW}</code>
          </pre>
        </li>
      </ol>

      <h2>What it does not do</h2>
      <ul>
        <li>It checks that a guard is present and placed correctly, not that the guard itself is correct.</li>
        <li>It does not check which way a condition points.</li>
        <li>It follows values within one file. Values passed through object properties or other modules are treated as untrusted.</li>
        <li>It covers JavaScript and TypeScript only.</li>
      </ul>
      <p>
        Every limitation has a case in the benchmark that counts against the score. Read the{' '}
        <a href={DOCS_URL}>invariant reference</a> or the <a href={REPO_URL}>source</a>.
      </p>
    </div>
  );
}
