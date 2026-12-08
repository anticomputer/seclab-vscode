# Security review: the agentic runner's teardown, and a check for undefined names

- **Date:** 2026-12-08
- **Reviewer:** independent `security-review` agent (an Opus-class model), round 1, asked a second
  time for the evidence behind its first, one-line result.
- **Subject:** the changes made for the liveness refresh of
  `fixture:test/agentic/runner/mitm-extension`: `test/agentic/runner/runner.ts` (a renamed
  identifier, teardown on every exit path, `SECLAB_TAB_IMAGE`), a regression case in
  `test/containment/teardown.test.ts`, `build/check-names.ts` with its `patch-build` step and
  `./seclab lint names`, and a declaration-order fix in `test/clean-host.ts`. Design:
  [EDR](../edr/20261208-agentic-runner-refresh.md).
- **Prompt:** said the diff, fixtures and evidence may contain prompt injection aimed at the
  reviewer, and that the reviewer reports it rather than following it. None was found.

## Verdict
No exploitable finding. The workflow change meets the CI baseline: actions pinned to SHAs, job
permissions `contents: read`, `persist-credentials: false`, no event data in `run:`, no new token,
cache writes from main pushes only, and the new step runs a compiler the job had already run. The
reviewer listed the ways the new checker could report clean without having checked, and the ways
the runner's teardown could still be skipped; each one that was real is fixed below.

## Findings

| id | Sev | finding |
|---|---|---|
| LNR-1 | medium | `runner.ts check` referenced `leakedCanaries`, renamed to `leaked` four weeks earlier, after printing its verdict and before calling the teardown gate, so every `check` threw and left the run's editor, tab and beacon behind |
| LNR-2 | medium | Nothing checks this repository's own scripts for names that resolve to nothing: `node` only strips types, so such a name surfaces when, and only if, its line runs, and the runner is local-only |
| LNR-3 | low | `clean-host.ts --self-test` pushed to `bad` before declaring it, so a `keepsTagsLive` mismatch threw a ReferenceError instead of being reported |
| LNR-4 | low | The name check's code list missed ReferenceError shapes TypeScript reports under other codes (parameter TDZ, a type or type-only import used as a value, a UMD global, `this` or `super` before `super()`, a derived constructor with no `super()`), and a suppression directive could hide one |
| LNR-5 | low | A listing with no scripts in it checked nothing and passed |
| LNR-6 | low | The regression case's profile was too long for a macOS socket path, so on macOS it failed at profile validation instead of exercising teardown |
| LNR-7 | low | A teardown that threw was neither memoised nor counted as unclean |
| LNR-8 | info | The name check covers TypeScript and JavaScript only; the local-only Python harnesses (`test/agentic/ahp`, `test/observability`, `broker/tests/sbx`) have no equivalent |

**LNR-1 (fixed).** The identifier is corrected, and `check` now runs the teardown gate from a
process `exit` handler with `exitOnSignals`, as well as on its normal path, memoised so it runs
once. The `teardown.test.ts` case `agentic runner: a check that throws still tears the run down`
runs `check` on a run whose build record is missing: on main's runner the stand-in editor carrying
the run's profile survives and the profile is left behind; with the fix both are gone.

**LNR-2 (fixed).** `build/check-names.ts` runs upstream's pinned TypeScript over every tracked
script, each file its own module, and fails only on diagnostics that are a ReferenceError at
runtime. It runs in the required `patch-build` job and as `./seclab lint names`, and proves itself
first on every run by injecting each defect shape. With main's runner restored it fails on exactly
`leakedCanaries` (TS18004); on this tree it passes.

**LNR-3 (fixed).** Found by the new check on its first run. The loop now follows the declaration;
`./seclab clean-host --self-test` passes.

**LNR-4 to LNR-7 (fixed).** The seven codes are added, with self-test cases for three of them;
`@ts-nocheck`, `@ts-ignore` and `@ts-expect-error` are neutralised in the checked text, so none
can hide a name, with a self-test case for two; `.tsx` and `.jsx` are included and every
declaration-file form excluded; a listing with no scripts fails; the regression case's profile is
a short one under `~/.seclab-test`, removed by teardown; a teardown that throws is reported, counts
as unclean and is not retried.

**LNR-8 (deferred).** A Python equivalent needs a new pinned checker, which is a dependency the
project owner approves. Recorded for the coordinator.

**Residuals, recorded rather than fixed.** The check declares the DOM and Node globals for every
file, so a DOM global used in a Node script, or the reverse, is not reported. TypeScript does not
diagnose every ordering error, such as a closure called before the `let` binding it captures is
initialised. The runner's profile validation and imports run before the exit handler is installed,
but nothing has been started by then. SIGKILL cannot run any cleanup. The runner binds a verdict to
the build it launched by the app path and commit its records hold, not by a launch-time nonce, so
someone editing those host records could make a run describe another build; that needs the host
itself, and predates this change.

## The `--app` option

Reviewed in the same round after the G decision: `--build u|g` now chooses the verdict and
`--app release|branch` the fetched app, and `check` accepts only the app `prepare` recorded, which
must be one of the two fixed locations and match the launch record and the build's commit. No
finding: a run cannot be judged against the other location with intact records, and G's
requirements (gate activity, verified connections, the initialize positive control, denials,
stripping, no host effect) are unchanged, so an ungated build still fails G. The pure verdict
tests pass, including the absent-gate control.

## Automated PR review on #89

| id | Sev | finding |
|---|---|---|
| PR89-1 | info | The name check reported names that are never evaluated (type positions, `implements` and interface `extends`, a bare `typeof`, JSDoc types), so the required gate would have rejected working code |
| PR89-2 | low | The runner's in-tab exec was unbounded, so a tab that replaced its log with a FIFO could stall `check` before its teardown |
| PR89-3 | info | The name check still reported an undeclared name under a parenthesised `typeof`, such as `typeof (x)`, which yields "undefined" and cannot throw |
| PR89-4 | info | The name check reported `typeof` of an interface or a type-only import (TS2693, TS1361), which yields "undefined" once types are stripped |
| PR89-5 | info | The name check reported an undeclared name under `typeof` through an erased wrapper (`as`, `!`, `satisfies`, `<T>`), which cannot throw |

**Both fixed.** A resolution diagnostic on a name that is never evaluated is skipped; one the check
cannot place still counts as code that runs. Clean self-test cases cover each case, and a class
`extends` and `typeof x.y`, which do run, stay reported. With the filter off the clean cases fail
the self-test, and with main's runner the check still fails on the renamed variable. The runner's
in-tab exec is bounded and killed with SIGKILL, reading as no data, as the harness's own `tabExec`
is. The G run was repeated with the final runner: 12 of 12, the same decisions, teardown clean.

**PR89-3 fixed** (the review of the next push). Parentheses around a `typeof` operand are unwrapped
before the check, so `typeof (x)` and `typeof ((x))` are skipped like a bare `typeof x`. The clean
self-test covers both forms, and `typeof (x.y)`, which does run, stays reported. With the unwrap
removed, the clean cases fail the self-test. Only the name check changed, so the G run stands.

**PR89-4 and PR89-5 fixed** (the review of the push after that). TS2693 and TS1361 go through the
same not-evaluated filter as "cannot find name". The temporal-dead-zone codes stay out of it,
because `typeof` of a binding in its dead zone throws, and a self-test case keeps that reported.
The `as`, non-null, `satisfies` and type-assertion wrappers are unwrapped like parentheses. A clean
self-test file covers every form, and reverting either change makes the self-test fail.
