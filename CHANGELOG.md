# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [semantic versioning](https://semver.org/).

## [1.0.0] - 2026-12-22

First release of the rebuilt tool.

### Added

- Analysis engine built on the Babel AST. It matches sinks through imports, `require`, aliases, `.bind` and `.call`. It traces values through constants, aliases, templates and helper functions, and it accepts a guard only if the guard checks the same value and controls the sink.
- Three sink kinds: function calls, dynamic-key writes (prototype pollution) and secret comparisons (timing leaks). Strict validation of `.patchback.yml`.
- CLI with `scan`, `check --base` and `init`. Reports in text, JSON, SARIF 2.1.0, GitHub annotations and Markdown.
- `check` mode reports only new violations and reads invariants from the base revision.
- Composite GitHub Action.
- Browser playground with live analysis and the benchmark.
- Labelled benchmark corpus of 42 cases, including known limitations.
- Tests for the engine, config, reporters, CLI and git check mode. CI on Linux and Windows, CodeQL and Dependabot.

### Removed

- The hackathon prototype: substring-based checker, demo auth server and dashboard.
