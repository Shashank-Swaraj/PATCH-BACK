/**
 * Starter invariants for a Node.js web service. `patchback init` writes this
 * file, and the playground loads it. Each entry describes one past fix that
 * must never be undone.
 */
export const STARTER_CONFIG = `# PATCHBACK invariants: security fixes this repository must keep.
# Reference: https://github.com/Shashank-Swaraj/PATCH-BACK/blob/main/docs/invariants.md
version: 1

ignore:
  - "**/*.test.*"
  - "**/__tests__/**"

invariants:
  - id: PB-PATH-001
    title: Served files must stay inside the public folder
    cwe: CWE-22
    severity: high
    origin: Path traversal fix in the file download route
    sink:
      call: ["*.sendFile", "*.download", "fs.createReadStream", "fs.readFile", "fs/promises.readFile"]
      args: [0]
    guard:
      # A startsWith/isInside/assert check on the value, before the call,
      # that returns, throws or skips when it fails.
      check: [startsWith, isInsideRoot, assertInsideRoot]

  - id: PB-CMD-001
    title: Shell commands must escape user input
    cwe: CWE-78
    severity: critical
    origin: Command injection fix in the ping tool
    sink:
      call: [child_process.exec, child_process.execSync]
      args: [0]
    guard:
      sanitize: [shellEscape, quote]

  - id: PB-PROTO-001
    title: Object merges must skip prototype keys
    cwe: CWE-1321
    severity: high
    origin: Prototype pollution fix in deepMerge
    sink:
      assign: dynamic-key
    guard:
      keyCheck: ["__proto__", "constructor", "prototype"]
      check: [isSafeKey]

  - id: PB-TIMING-001
    title: Secrets must be compared in constant time
    cwe: CWE-208
    severity: medium
    origin: Timing-safe token comparison fix
    sink:
      compare: "(token|secret|signature|hmac|digest|apikey|password)"
    guard:
      use: crypto.timingSafeEqual
`;
