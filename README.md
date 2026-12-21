# PATCHBACK

[![CI](https://github.com/Shashank-Swaraj/PATCH-BACK/actions/workflows/ci.yml/badge.svg)](https://github.com/Shashank-Swaraj/PATCH-BACK/actions/workflows/ci.yml)
[![CodeQL](https://github.com/Shashank-Swaraj/PATCH-BACK/actions/workflows/codeql.yml/badge.svg)](https://github.com/Shashank-Swaraj/PATCH-BACK/actions/workflows/codeql.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**A CI gate that fails pull requests which remove or bypass a past security fix.**

When a vulnerability gets fixed, the fix usually leaves a guard behind: a path check before `sendFile`, an escape call before `exec`, a `__proto__` filter in a merge, a `timingSafeEqual` instead of `===`. Months later a refactor moves the call into a helper, renames a variable or "simplifies" a comparison, and the guard quietly disappears. Code review sees a tidy diff. Dependency scanners see nothing, because no dependency changed.

PATCHBACK lets you write each fix down as an **invariant** in `.patchback.yml`. On every pull request it parses the changed JavaScript and TypeScript files, finds every call that invariant protects, traces the value that reaches it, and blocks the merge if the guard is gone, bypassed, or applied to the wrong value.

**[Try it in the browser →](https://shashank-swaraj.github.io/PATCH-BACK/)** The playground runs the real engine client-side; no code leaves the page.

![The playground blocking a refactor that moved sendFile into a helper and lost the path check](docs/images/playground.png)

## Why I built this

The motivating case is [regreSSHion (CVE-2024-6387)](https://www.qualys.com/2024/07/01/cve-2024-6387/regresshion.txt): a 2006 OpenSSH fix was undone by a 2020 change, and the hole shipped for almost four years. Nothing was wrong with the dependencies, and the diff that reintroduced it looked harmless. That class of bug, a *regression of a known fix*, is invisible to version scanners and hard for generic rule packs, because they don't know which three lines in your repository are load-bearing.

PATCHBACK is deliberately narrow: it does not try to find new vulnerabilities. It remembers the ones you already fixed, and it explains every verdict with a trace you can check by hand.

## What it catches

The fix, as it was merged after an incident:

```js
app.get('/file', (req, res) => {
  const file = path.resolve(root, String(req.query.file));
  if (!file.startsWith(root + path.sep)) return res.sendStatus(403);
  return res.sendFile(file);
});
```

A later "harmless" refactor that moves the call into a helper:

```js
function sendAsset(res, filePath) {
  return res.sendFile(filePath);
}
app.get('/file', (req, res) => sendAsset(res, path.resolve(root, String(req.query.file))));
```

```text
$ patchback scan
PATCHBACK 1.0.0 · scan · 4 invariants · 1 file · 1 sink checked · 12 ms

server.js
  2:10    high      PB-PATH-001  Served files must stay inside the public folder (CWE-22)
          res.sendFile() receives `filePath` without a `startsWith` / `isInsideRoot` / `assertInsideRoot` check that stops execution when it fails.
            - `filePath` is parameter 2 of `sendAsset()`
            - `sendAsset()` is called on line 4 with `path.resolve(root, String(req.query.file))`
            - `path.resolve(root, String(req.query.file))` is not checked or sanitized

FAIL  1 violation
```

The analysis is structural, not textual. A guard counts only if it:

- tests **the same value** that reaches the sink (a check on another variable doesn't count);
- **dominates** the sink: it sits in an enclosing `if`, ternary or `&&`, or an earlier `if (...) return/throw/continue/break` in the same function, or it is an assertion helper that throws;
- is **not undone** by a reassignment between the check and the call.

Values are followed through `const` aliases, string templates and concatenation, and into helper functions: a parameter is safe only if every call site in the file passes a safe value (up to four calls deep). Sinks are matched through ES imports, `require`, namespace imports, the `node:` prefix, destructuring, `.bind`, `.call`, and computed property names that evaluate to a constant. A guard name that appears only in a comment or a dead branch does not count.

Four rule kinds ship in the starter config:

| Invariant | Sink | Guard |
| --- | --- | --- |
| Path traversal (CWE-22) | `*.sendFile`, `*.download`, `fs.readFile`, `fs.createReadStream` | a `startsWith` / `isInsideRoot` check that exits, or an assertion |
| Command injection (CWE-78) | `child_process.exec`, `execSync` | every interpolated part passes through `shellEscape` / `quote` |
| Prototype pollution (CWE-1321) | `target[key] = …` where `key` comes from `for…in`, `Object.keys`, `Object.entries` | the key is compared with `__proto__` / `constructor` / `prototype`, or a blocked-key Set |
| Timing leak (CWE-208) | `===` / `!==` on a value named like a token, secret, HMAC or signature | use `crypto.timingSafeEqual` |

You can write your own for any function or method; see the [invariant reference](docs/invariants.md).

## Quick start

PATCHBACK needs Node.js 22.18+ or 24.11+. It isn't on npm yet, so install it from GitHub:

```sh
npm install --global github:Shashank-Swaraj/PATCH-BACK
cd your-project
patchback init            # writes a starter .patchback.yml
patchback scan            # checks every JS/TS file
```

Edit `.patchback.yml` so each invariant describes a fix your project actually made:

```yaml
version: 1
invariants:
  - id: PB-PATH-001
    title: Served files must stay inside the public folder
    cwe: CWE-22
    severity: high
    origin: "Path traversal fix in #142"
    files: ["src/routes/**"]
    sink:
      call: ["*.sendFile", "fs.createReadStream"]
      args: [0]
    guard:
      check: [startsWith, isInsideRoot]
```

## Use it in CI

The repository is a GitHub Action. It checks the files a pull request changes and annotates the offending lines:

```yaml
# .github/workflows/patchback.yml
name: PATCHBACK
on: pull_request
permissions:
  contents: read
jobs:
  patchback:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0              # the base commit must be available
      - uses: Shashank-Swaraj/PATCH-BACK@v1
```

| Input | Default | Meaning |
| --- | --- | --- |
| `base` | the PR's base commit | Revision to compare against |
| `config` | `.patchback.yml` | Invariant file |
| `strict` | `false` | Also fail on violations that already existed at the base |
| `sarif` | none | Also write a SARIF file for `github/codeql-action/upload-sarif` |

Two design choices matter for a security gate:

- **Only new violations block.** A finding that already existed at the base is reported but doesn't fail the PR, so you can adopt PATCHBACK on an old codebase without fixing everything first. `--strict` turns that off.
- **Invariants are read from the base commit.** A pull request can't delete or weaken the rule that would block it. Use `--config-from head` only if you trust the PR's author.

Other CI systems can run the CLI directly:

```sh
patchback check --base origin/main --format sarif --output patchback.sarif
```

## CLI

```text
patchback scan [paths...]        Check every source file under the paths (default: .)
patchback check --base <rev>     Check files changed since <rev>; fail on new violations
patchback init                   Write a starter .patchback.yml

-c, --config <file>    Invariant file (default: .patchback.yml)
-f, --format <name>    text, json, sarif, github or markdown (default: text)
-o, --output <file>    Write the report to a file instead of standard output
    --sarif <file>     Also write a SARIF report (for GitHub code scanning)
    --strict           check: also fail on violations that already existed at <rev>
    --config-from <x>  check: read invariants from "base" (default) or "head"
```

Exit codes: `0` pass, `1` blocking violations or unparseable files, `2` usage or configuration error. A file that fails to parse fails the run; it is never skipped silently.

The SARIF output includes CWE tags, `security-severity` scores and stable fingerprints, so GitHub code scanning can track findings across commits.

## Benchmark

42 hand-written cases, each labelled vulnerable or safe before running the tool. The cases PATCHBACK gets wrong stay in the set and count against it.

| Precision | Recall | False-positive rate | Median time per file |
| --- | --- | --- | --- |
| 95.2% | 87.0% | 5.3% | under 1 ms |

```sh
npm run benchmark            # prints the per-case table
```

This is a synthetic corpus that shows what the analysis handles and where it stops; it is **not** a measurement on real-world code. The full table is in [docs/benchmark.md](docs/benchmark.md), and the [playground](https://shashank-swaraj.github.io/PATCH-BACK/#/benchmark) recomputes it live.

## Limitations

These are known, documented, and included in the benchmark as failures:

- **Guard polarity isn't checked.** `if (p.startsWith(root)) return;` (backwards) counts as a guard. PATCHBACK confirms that a check on the right value exits, not which way it points.
- **The check itself isn't validated.** `startsWith(root)` without a trailing separator lets `/public-evil` through.
- **Dynamic dispatch** (`res[method](file)` with a run-time method name) isn't matched.
- **Analysis is per file.** A check done in middleware and stored on `req` isn't visible at the sink, which gives a false alarm. Values that cross module boundaries are treated as untrusted.
- **JavaScript and TypeScript only.**

## How it is built

```
bin/patchback.js      CLI
src/config.js         strict schema validation for .patchback.yml
src/analyze.js        Babel AST analysis: sink matching, value tracing, guard dominance
src/report/           text, JSON, SARIF 2.1.0, GitHub annotations, Markdown summary
src/node/             file discovery, git integration (no shell; revisions validated)
action.yml            composite GitHub Action
benchmark/            labelled corpus and scorer
web/                  React + Vite playground (runs the engine in the browser)
test/                 node:test suite: engine, config, reporters, CLI, git check mode
```

The engine (`src/`) has no Node-only dependencies, which is why the same code runs in the CLI, the Action and the browser.

```sh
npm ci
npm test               # unit, CLI and git-integration tests
npm run lint
npm run benchmark
npm ci --prefix web && npm run web:dev   # playground on localhost
```

## Roadmap

- Cross-file analysis (follow values through local imports)
- Guard polarity and separator-aware prefix checks
- `patchback suggest`: draft an invariant from a fix commit's diff
- Publish to npm

## Origin

PATCHBACK started as a team prototype at the AVISHKAR FET hackathon (Jain University, October 2026). I rebuilt it from scratch afterwards; the engine, CLI, Action, playground and benchmark in this repository are that rebuild. Thanks to my hackathon teammates for the original idea work and the first demo.

## License

[Apache-2.0](LICENSE) © Shashank Swaraj. Security issues: see [SECURITY.md](SECURITY.md).
