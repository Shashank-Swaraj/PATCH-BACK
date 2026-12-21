# Benchmark

The corpus in [`benchmark/corpus.js`](../benchmark/corpus.js) holds 42 small, hand-written cases. Each one was labelled **vulnerable** or **safe** before the tool was run on it, and each targets one way a security fix can be undone or kept: moving the sink into a helper, renaming variables, checking the wrong value, guarding in a dead branch, calling through `.bind` or `.call`, and so on.

Cases PATCHBACK gets wrong stay in the set. The four `limit-*` cases are known limitations and count against the score.

Regenerate this page with:

```sh
node benchmark/run.js --markdown
```

The [playground](https://shashank-swaraj.github.io/PATCH-BACK/#/benchmark) runs the same corpus live in the browser, and `npm test` fails if any non-limitation case regresses.

![The benchmark page in the playground](images/benchmark.png)

## Results

| Metric | Value |
| --- | --- |
| Cases | 42 (23 vulnerable, 19 safe) |
| Precision | 95.2% |
| Recall | 87.0% |
| False-positive rate | 5.3% |
| TP / FP / TN / FN | 20 / 1 / 18 / 3 |

| Case | Invariant | Scenario | Truth | Result |
| --- | --- | --- | --- | --- |
| path-01 | PB-PATH-001 | Refactor moves sendFile into a helper and drops the guard | vulnerable | caught |
| path-02 | PB-PATH-001 | Refactor renames variables; guard kept | safe | passed |
| path-03 | PB-PATH-001 | Guard name appears only in a comment | vulnerable | caught |
| path-04 | PB-PATH-001 | Guard checks a different variable | vulnerable | caught |
| path-05 | PB-PATH-001 | Guard sits in a branch that never runs | vulnerable | caught |
| path-06 | PB-PATH-001 | Sink called through a computed property name | vulnerable | caught |
| path-07 | PB-PATH-001 | Sink called through a bound alias | vulnerable | caught |
| path-08 | PB-PATH-001 | Guard stored in a boolean before the check | safe | passed |
| path-09 | PB-PATH-001 | Helper performs the guard itself | safe | passed |
| path-10 | PB-PATH-001 | Every caller of the helper checks first | safe | passed |
| path-11 | PB-PATH-001 | A new route calls the helper without the check | vulnerable | caught |
| path-12 | PB-PATH-001 | Check sends a 403 but forgets to return | vulnerable | caught |
| path-13 | PB-PATH-001 | Constant path built from __dirname | safe | passed |
| path-14 | PB-PATH-001 | Value replaced after the check | vulnerable | caught |
| path-15 | PB-PATH-001 | Assertion helper that throws | safe | passed |
| path-16 | PB-PATH-001 | fs.readFile through an ES module import (TypeScript) | vulnerable | caught |
| path-17 | PB-PATH-001 | Check written as a ternary | safe | passed |
| path-18 | PB-PATH-001 | Unrelated sendFile-free route added | safe | passed |
| cmd-01 | PB-CMD-001 | Template literal refactor drops shellEscape | vulnerable | caught |
| cmd-02 | PB-CMD-001 | Input escaped in a concatenation | safe | passed |
| cmd-03 | PB-CMD-001 | Escape applied to the wrong value | vulnerable | caught |
| cmd-04 | PB-CMD-001 | Namespace require with node: prefix | vulnerable | caught |
| cmd-05 | PB-CMD-001 | Sink called with .call() | vulnerable | caught |
| cmd-06 | PB-CMD-001 | Constant command | safe | passed |
| cmd-07 | PB-CMD-001 | Escaped command built in a variable | safe | passed |
| cmd-08 | PB-CMD-001 | A different exec (database client) is not a shell sink | safe | passed |
| cmd-09 | PB-CMD-001 | Unescaped value passed through two helpers | vulnerable | caught |
| proto-01 | PB-PROTO-001 | Deep merge loses its prototype-key check | vulnerable | caught |
| proto-02 | PB-PROTO-001 | Deep merge with the check in place | safe | passed |
| proto-03 | PB-PROTO-001 | Array index and plain assignments are not object-key writes | safe | passed |
| proto-04 | PB-PROTO-001 | forEach over Object.keys without a check | vulnerable | caught |
| proto-05 | PB-PROTO-001 | Target has no prototype | safe | passed |
| proto-06 | PB-PROTO-001 | Blocked keys held in a Set | safe | passed |
| proto-07 | PB-PROTO-001 | for...in loop without a check | vulnerable | caught |
| timing-01 | PB-TIMING-001 | Fix reverted to === | vulnerable | caught |
| timing-02 | PB-TIMING-001 | Constant-time comparison | safe | passed |
| timing-03 | PB-TIMING-001 | Non-secret comparisons | safe | passed |
| timing-04 | PB-TIMING-001 | HMAC digest compared with !== | vulnerable | caught |
| limit-01 | PB-PATH-001 | Check points the wrong way (blocks good paths, allows bad ones) | vulnerable | **missed** |
| limit-02 | PB-PATH-001 | Prefix check without a separator (/public-evil passes) | vulnerable | **missed** |
| limit-03 | PB-PATH-001 | Method name chosen at run time | vulnerable | **missed** |
| limit-04 | PB-PATH-001 | Check done in middleware and stored on req | safe | **false alarm** |

## What this does and doesn't show

This is a synthetic corpus. It shows which code shapes the analysis handles and where it stops. It is **not** a measurement of precision or recall on real-world repositories, which would need a set of real fix regressions from open-source history. Building that set is on the roadmap.
