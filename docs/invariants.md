# Invariant reference

PATCHBACK reads its rules from `.patchback.yml` (or a `.json` file with the same shape) at the root of the repository. Each entry under `invariants` records one security fix that must not be undone: the dangerous call it protects (the **sink**) and the check or sanitizer that now protects it (the **guard**).

The file is validated strictly. An unknown key, a typo in a sink kind, or a missing guard is a configuration error (exit code 2), not a rule that silently never fires.

```yaml
version: 1

ignore:                      # optional: files no invariant applies to
  - "**/*.test.*"
  - "**/__tests__/**"

invariants:
  - id: PB-PATH-001          # required
    title: Served files must stay inside the public folder
    cwe: CWE-22
    severity: high
    origin: "Path traversal fix in #142"
    message: "See the incident review in docs/security/2026-03.md."
    files: ["src/routes/**"]
    sink:
      call: ["*.sendFile", "fs.createReadStream"]
      args: [0]
    guard:
      check: [startsWith, isInsideRoot]
```

## Top level

| Key | Required | Meaning |
| --- | --- | --- |
| `version` | no | Must be `1` if present. |
| `ignore` | no | Glob patterns (picomatch syntax, relative to the repository root) for files that are never checked. |
| `invariants` | yes | A non-empty list of invariants. |

## Invariant fields

| Key | Required | Meaning |
| --- | --- | --- |
| `id` | yes | Unique identifier. Letters, digits, `.`, `_` and `-`. Shown in every finding and used as the SARIF rule id. |
| `title` | no | One-line description. Defaults to the id. |
| `cwe` | no | A CWE reference such as `CWE-22`. Added to SARIF tags. |
| `severity` | no | `low`, `medium`, `high` (default) or `critical`. Mapped to SARIF levels and `security-severity` scores. |
| `origin` | no | Where the fix came from: an issue, PR or advisory. Shown in reports so reviewers know why the rule exists. |
| `message` | no | Extra text put in front of every finding for this invariant. |
| `files` | no | Glob patterns. If set, the invariant applies only to matching files. |
| `sink` | yes | Exactly one of `call`, `assign` or `compare`. |
| `guard` | depends | What makes a sink safe. Required for `call` and `assign` sinks. |

## Sinks

### `call`: a function or method call

```yaml
sink:
  call: ["*.sendFile", child_process.exec]
  args: [0]          # argument positions to check, from 0 (default [0])
```

Call patterns:

| Pattern | Matches |
| --- | --- |
| `*.sendFile` | any method named `sendFile`, on any object |
| `child_process.exec` | `exec` from the `child_process` module, however it was imported: `require`, `import`, `import * as`, destructuring, the `node:` prefix, `.bind`, `.call` |
| `res.sendFile` | a call written literally as `res.sendFile(...)` |
| `eval` | the global function, including `globalThis.eval` |

A method name built at run time (`res[method]`) is not matched. A call made through `.apply` or with spread arguments is reported as unverifiable, because the argument at the checked position can't be determined.

### `assign: dynamic-key`: writes with an attacker-chosen key

```yaml
sink:
  assign: dynamic-key
```

Matches computed writes such as `target[key] = value` where `key` comes from iterating over another object: `for (const key in source)`, `for (const key of Object.keys(source))` (also `Object.entries`, `Object.getOwnPropertyNames`, `Reflect.ownKeys`), or the parameter of a `forEach` / `map` / `reduce` / similar callback over one of those. Writes to an object created with `Object.create(null)` are exempt, because it has no prototype to pollute.

### `compare`: comparing a secret with `===`

```yaml
sink:
  compare: "(token|secret|signature|hmac|digest)"
```

A case-insensitive regular expression for variable and property names. Any `===`, `==`, `!==` or `!=` with an operand whose name matches is a finding. Comparisons with literals, `undefined`, `typeof`, `void`, or a `.length` / `.size` are ignored, because they don't compare secret contents.

## Guards

### `check`: a validation that stops execution when it fails

```yaml
guard:
  check: [startsWith, isInsideRoot, assertInsideRoot]
```

A call to one of these names counts as a guard only if all of the following are true:

1. It takes the value that reaches the sink, either as the object (`file.startsWith(root)`) or as an argument (`isInsideRoot(root, file)`). A variable derived from that value also counts, for example `const relative = path.relative(root, file)`.
2. It controls the sink. Either the sink is inside the `if`, ternary or `&&` that contains the check, or an earlier statement in an enclosing block is `if (<check>) <exit>`, where the exit is `return`, `throw`, `continue`, `break` or `process.exit()`. A standalone call to a name in `check` (an assertion helper such as `assertInsideRoot(file)`) also counts. The check result may be stored in a `const` first.
3. The value isn't reassigned between the check and the sink.

The search stays inside the function that contains the sink. A check written only in a comment, on a different variable, or in a branch the sink isn't in doesn't count.

PATCHBACK does not check which way the condition points, or whether the check itself is correct (for example `startsWith(root)` without a trailing separator). See [Limitations](../README.md#limitations).

### `sanitize`: a function the value must pass through

```yaml
guard:
  sanitize: [shellEscape, quote]
```

The value is safe if it is the result of a call to one of these names. For template literals and string concatenation, every part that isn't a constant must be sanitized on its own: `` `ping ${shellEscape(host)}` `` is safe, `` `ping ${shellEscape(host)} ${count}` `` is not.

### `keyCheck`: blocked property names (for `assign` sinks)

```yaml
guard:
  keyCheck: ["__proto__", "constructor", "prototype"]
  check: [isSafeKey]
```

The write is guarded if it is controlled (as described under `check`) by a comparison of the key with one of these strings (`key === '__proto__'`), or by `.includes`, `.has` or `.indexOf` on an array or `Set` that holds one of them. A call to a name in `check` with the key as argument also counts.

### `use`: the safe replacement (for `compare` sinks)

```yaml
guard:
  use: crypto.timingSafeEqual
```

Only used in the finding message. `compare` sinks have no guard: the fix is to stop comparing with `===`.

## How values are traced

When PATCHBACK finds a sink, it follows the checked argument back to where it comes from:

- **Constants are safe**: literals, constant concatenations, `__dirname`, `__filename`, `import.meta`, `process.cwd()`, and `path` / `url` functions called only with constants.
- **Aliases are followed**: `const a = b` carries the guard status of `b`.
- **Parameters are followed into callers.** A parameter is safe only if every call to that function in the same file passes a safe value, up to four calls deep. Exported functions, functions passed as callbacks or stored as methods, and parameters that are destructured or reassigned are treated as untrusted, because PATCHBACK can't see all their callers.
- **Loop variables are untrusted.**
- Everything else, such as request data, function results and values imported from other files, is untrusted unless a guard covers it.

Every finding includes the trace, step by step, so you can check the reasoning by hand.

## Choosing the config in pull requests

`patchback check` reads the invariant file from the base revision by default, so a pull request can't delete the rule that would block it. If the file doesn't exist at the base (for example, the PR that adds PATCHBACK), the working-tree copy is used, with a note in the output. Pass `--config-from head` to always use the pull request's copy.
