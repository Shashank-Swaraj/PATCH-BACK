# Security policy

PATCHBACK is a security tool, so a bug that lets a regression through, or that lets a pull request get past the gate, is treated as a security issue.

## Reporting a vulnerability

Please report it privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability**. Don't open a public issue for it.

Include the PATCHBACK version, the invariant config, and the smallest code sample that shows the problem. I aim to reply within a week.

## In scope

- Code that removes or bypasses a guard but still passes, when the shape is one the [invariant reference](docs/invariants.md) says is handled.
- Ways for a pull request to change which invariants it is checked against.
- Command or argument injection through the CLI or the GitHub Action inputs.
- Anything that makes the playground send code off the page.

## Out of scope

- The limitations listed in the [README](README.md#limitations). They are known and tracked in the benchmark.

## Supported versions

Only the latest release gets fixes.
