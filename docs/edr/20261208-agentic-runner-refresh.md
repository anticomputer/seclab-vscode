# The agentic runner's liveness refresh: a G run on main's release, and a check for names that would throw

- **Status:** accepted
- **Date:** 2026-12-08
- **Deciders:** Coordinator (2026-12-08): refresh the evidence as a G run on main's attested release,
  keep the 2026-11-06 U run as the historical baseline, and add a check for undefined names.
- **Related:** [liveness gate](20261109-liveness-gate.md), [agentic probe runner](20261106-agentic-probe-runner.md),
  [security review](../security-reviews/20261208-agentic-runner-refresh.md)

## Context

The weekly liveness refresh of 2026-12-07 failed: the evidence for
`fixture:test/agentic/runner/mitm-extension` was a record from 2026-11-06, older than 30 days.
Re-running it found two things.

1. **The runner could not complete.** Since 2026-11-12, `runner.ts check` referenced a variable a
   refactor had renamed, after printing its verdict and before calling the teardown gate, so every
   `check` threw and left the run's editor, tab and beacon behind (LNR-1). Nothing noticed for four
   weeks: the runner is local-only, `node` only strips types, so a name that resolves to nothing
   surfaces only when its line runs, and nothing checks this repository's own scripts (LNR-2).
2. **The U arm no longer describes main.** U was designed to judge an *ungated* build and expect
   it vulnerable. On 2026-11-06 main's release had no agent-host gate, so U ran on the release.
   Main's release now carries patch 0015. Run as U on 2026-12-08, the window logged
   `ahp-gate.disabled:deny`, never connected, and the U checks failed, as they should on a gated
   build.

## Decision

**Runner.** `check` runs the teardown gate however it ends: normally, on an exception, or on SIGINT
or SIGTERM, once, and a teardown that throws counts as unclean. The verdict letter and the app are
separate: `--build u|g` chooses what the run is judged as, and `--app release|branch` which fetched
app it runs (by default U the release, G the branch build, as before). The runner also takes
`SECLAB_TAB_IMAGE`, as the other harnesses do.

**Evidence.** The subject is refreshed by a G run on main's attested release, with agents enabled by
the launch environment, judged CONTAINED by the gate's own decisions and its positive control. The
2026-11-06 U run stays the historical baseline. That a gated build fails without its gate now rests
on the probes that run their own baselines on every run: `./seclab test agent-registration` and
`./seclab test chat-dispatch`.

**`SECLAB_AGENTS_ENABLED=1`.** The harness sets it only on the editor launch it makes; it is not
written to any profile or setting. It does not change the release build's default: the setting's
registered default is `false`, and the U attempt below, launched without the variable, logged
`ahp-gate.disabled:deny`. A tab cannot set it either: the gate ignores the user, remote and
workspace settings layers, and the runner's own A23 check sets `seclab.agents.enabled` to `false`
in the profile and confirms that is not what enabled the connection.

**Names.** `build/check-names.ts` runs upstream's pinned TypeScript over every tracked script, each
file its own module, and fails only on diagnostics that are a ReferenceError at runtime, with
suppression directives neutralised. It proves itself on injected defects every run. It runs in the
required `patch-build` job, which already installs upstream's dependencies with their registry
signatures checked, so it adds no dependency, and locally as `./seclab lint names`. With main's
runner restored it fails on exactly the renamed variable (TS18004); its first run also found a
second latent ReferenceError, in `clean-host`'s self-test (LNR-3). Python harnesses are not covered
(LNR-8, deferred: a checker would be a new dependency).

## Evidence on record

Main's attested release: build-macos run `45339158790`, head `935a32ff`, provenance verified
against this repository's build-macos workflow on main (the run's first attempt failed on a
transient registry error and was re-run unchanged). The sbx tab template was built from this
tree's REH, whose patch queue is main's, under a per-build tag. Both runs were launched in the
background through `test/window.ts`, and each ended with the teardown gate clean and the focus
watcher reporting no steal.

- **`fixture:test/agentic/runner/mitm-extension`:** G run of `test/agentic/runner/runner.ts
  --build g --app release` on the sbx driver, 2026-12-08: 12 of 12 checks. The takeover held the
  agent-host socket, the window connected to it and 17 probes were sent. The gate ran in the shipped
  build, every opened connection was verified (2 of 2), the real agent host's root state passed
  (`ahp-gate.initialize:allow`, the positive control), and the gate denied the probes by its own
  decisions: 11 reverse requests, 4 actions and 2 methods, with the configuration mirror stripped
  (99 root-config strips). No marker, no beacon hit, no canary reported.

The U attempt on the same release, the same day, judged 4 of 8: the window logged
`ahp-gate.disabled:deny` and never connected, so the checks that expect an ungated build failed.
That is the expected result on a gated release, recorded here because it is why the subject is
now refreshed by G.

The G run was repeated the same day with the runner as landed, after the automated review on the
pull request bounded its in-tab exec: the same 12 of 12, the same decision counts, teardown clean.
