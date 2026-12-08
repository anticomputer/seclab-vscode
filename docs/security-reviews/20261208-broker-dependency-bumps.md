# Security review: broker Python dependency and docker CLI bumps (round 22)

- **Date:** 2026-12-08
- **Scope:** "deps: broker packaging 26.4, pypi-attestations 0.0.32, sigstore 4.6.0; docker CLI
  29.10.0". This supersedes Dependabot #84 and #83:
  - packaging 26.4 in the unit-test and harness locks, pinned to the pure wheel's hash only;
  - the attestation verifier's lock regenerated with pip-compile, after which requests, certifi
    and charset-normalizer leave the closure, and pip-compile's extras are stripped;
  - the harness docker CLI image to 29.10.0.
  - **Threat model:**
    - an incomplete closure once the extras are stripped;
    - a pin missing from the register, or registered and unused;
    - a changed publisher;
    - an sdist hash in a pure-wheel lock;
    - an inconsistent image pin;
    - code still importing a dropped package.
- **Reviewer:** a security-review agent on an Opus-class model with long context, read-only.

## Findings
None.

Probed and held (offline):
- The verifier lock's closure is complete by its `# via` comments, with the extras'
  dependencies pinned.
- `broker/deps.json` covers exactly the 40 pins across the five locks, and the bumped packages'
  publishers are unchanged.
- packaging 26.4 has the same single hash in every lock. The harness lock isn't a pure-wheel
  lock.
- The docker CLI pin agrees across the Dockerfile, `deps.json` and the register.
- Nothing imports requests.
- **Prompt injection.** None found.
- Upstream artifact identities couldn't be verified offline. The provenance gate covers them:
  30 attestations verified against registered publishers on the pinned digests.
