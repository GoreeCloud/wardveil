# Protected synthetic TLS policy experiment

| Document control | Value |
| --- | --- |
| Internal document revision | rev.2 |
| Last edited | 2026-12-09T10:26:59-06:00 |
| Status | Development only; hosted qualification required |

This extends the existing source-pinned Mesh TLS experiment with two source-owned policy helpers. Exact Identity #10 and GoreeShield #54 source files are individually SHA-256 checked, copied into fresh temporary Go modules, and compiled without external dependencies, downloads, cgo, repository scripts, or persistent installation. Trusted local test code constructs fixed owner-enrollment and consent records; no real tokens, user data or accounts. The fixed child runs Identity then GoreeShield before each transport probe. Only successful policy checks permit a synthetic probe. Seven denial cases (foreign, revoked, stale enrollment, missing grant, foreign consent, stale consent, withdrawal) must cause no additional connection. A source mismatch, helper error or unexpected trace fails the experiment. Existing independent peer counts and exact attempt sequence remain mandatory. The wrong-certificate peer must receive no HTTP request.

Use the exact reviewed Mesh #172, Identity #10, GoreeShield #54 checkouts and existing trusted Go, Node 24, Python, OpenSSL, strace on an authorized Linux test environment. Run `python3 -I -B tools/isolation/mesh_tls_observation.py /path/to/mesh --identity-checkout /path/to/identity --privacy-checkout /path/to/goreeshield`. The protected-policy-fixture hosted job checks exact source heads. Actual Go compilation and ptrace must pass before qualification; stop on unavailable toolchain or capture, do not bypass host restrictions. No source checkout scripts executed. The parent deletes temporary source, compiled executables, consent records, trace and keys.

Limits: a synchronous sequence of synthetic policy decisions is not an atomic production authorization decision. The test verifier and enrollment records are fabricated; no actual Identity token validation, owner invitation lifecycle, trusted clock, real consent, revocation-race fencing or Open Sync integration is provided. The observed TCP attempts are not full network or origin evidence. Never treat the fixture as a production authorization API or a release gate. ProductionReady stays false.

The first protected hosted experiment failed with a generic reason. A separate local reproduction confirmed child exit signals appear as non-connect records in the default strace output. Explicitly select `-e signal=none` while retaining every connect syscall and strict exact-record validation; never discard unexpected connect records. Fixed aggregate stage codes distinguish policy build, child, trace and receipt failure without disclosing raw source, paths or trace. Corrected hosted qualification remains required.
