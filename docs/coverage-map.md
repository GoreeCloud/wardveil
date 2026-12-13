# Coverage Map — development snapshot evaluator

Coverage Map distinguishes completed configured security assessment coverage
from findings or security clearance. This first-party offline development
library and command do not discover, enroll, scan, authenticate or mutate
assets. The authorized collector must select the latest record per asset
and required scope, authenticate its evidence, independently set policy
and exact revision digests, and protect records. No runtime integration,
authorization, release decision, historical findings closure, or deployed
coverage is established.

## Local command

Build with `go build -o /path/to/private/wardveil-coverage ./cmd/wardveil-coverage`
and run `wardveil-coverage < authorized-snapshot.json`. The command accepts
one JSON object on stdin (4 MiB maximum), evaluates against the local UTC
clock after decoding, emits JSON on stdout, and returns exit 1 on invalid
input or I/O failure (sanitized error on stderr). Extra arguments return
exit 2. It does not open paths or make network requests. Treat input and
output as private operational data. Use synthetic fixtures in development.

Example (all identifiers and digests are synthetic, no actual asset):

```json
{
  "version": 1,
  "assets": [{
    "id": "11111111111111111111111111111111",
    "revision_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "policy_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    "required": [
      {"scope": "npm-advisory", "max_age_seconds": 3600},
      {"scope": "compromise", "max_age_seconds": 900}
    ]
  }],
  "evidence": []
}
```

Output: one unknown asset and two missing checks, no security verdict.
The policy sets the required checks, rather than the scanner deciding
what counts as comprehensive. A narrow npm advisory check cannot satisfy
dependency-vulnerability or compromise assessment requirements.

## Contract and limitations

- Maximum 1024 enrolled assets, eight unique requirements per asset and
  8192 evidence records; explicit nonempty inventory and evidence array.
  Use opaque random 128-bit asset IDs (32 lowercase hex characters),
  lowercase SHA-256 revision, policy and evidence digests.
- Scope allowlist: malware, npm-advisory, dependency-vulnerability,
  configuration, compromise, integrity, exposure, recovery. The caller
  determines applicability; additional scopes require reviewed evolution.
- Evidence fields: asset_id, scope, revision_sha256, policy_sha256,
  evidence_sha256, observed_at, valid_until, outcome and findings.
  Timestamps are positive UTC Unix seconds; future observations and
  reversed expiration reject. Maximum age is 1–7776000 seconds; the
  maximum age boundary is inclusive, evidence expiry exclusive.
- Check state: missing, superseded (revision or policy drift), overdue,
  current. Outcome is separate: completed, failed or inconclusive; missing
  is unknown. Findings are reported, none_reported or unknown. Failed or
  inconclusive checks cannot claim none_reported; completed checks require
  a known reported/none_reported outcome.
- Asset state precedence: current failed/inconclusive check = failing;
  otherwise any overdue check = overdue; all missing = unknown; all
  configured checks current and completed = assessed; otherwise partial.
  Per-check states and reported findings are preserved, including on
  superseded and overdue records. Counts are not a security score.
  Assessed does not mean clean. Only supplied records are reflected;
  a historical finding omitted from this snapshot is not closed.
- Strict exact object schemas, duplicate/alias rejection and bounds;
  unknown scope, unenrolled records, ambiguous multiple records for a
  scope or invalid records reject the entire snapshot.
- Deterministic ordering by asset ID and check scope. No raw reports,
  names, URLs, paths, credentials or arbitrary text in the output.

Future authenticated collectors, policy governance, historical finding
management, persistence, access control, GC UI and Mesh integration are
required. Do not use this tool as a release gate. Rollback is a reviewed
source revert; no operational inventory or persistent data is migrated.

## TrustProof bridge — combined development candidate

The internal durable guard's AdmitNPMCoverage path integrates the #50
TrustProof and #64 Coverage Map contracts with #56 strict event decoding.
It requires an independently authorized asset/policy binding and exact
source revision; validates the configured requirements before consuming
a signed, database-fresh receipt; and emits only npm-advisory coverage.
The evidence reference is the SHA-256 of existing canonical signed claims.
The observed time is scan completion. Validity ends at the earliest of
receipt expiry, database update deadline (conservatively floored to a
whole second), scan age and database age limits. Coverage Map also applies
the asset's own scope-age requirement. A completed record can have
reported findings; other required scopes remain missing. No partial
success is exported for rejected inputs. A replay cannot emit another
record through the same intact durable guard.

The caller must independently establish enrollment, the actual policy
contents/digest and provenance of scanner execution and observations.
The v1 receipt does not authenticate asset or policy identifiers;
matching independently supplied binding values is not authentication.
No persistent record publication, transaction joining a ledger marker
to an inventory update, signer lifecycle, or live authorization exists.
A crash after receipt consumption but before publication may lose the
record; do not reset the journal to retry. Reissuing a different receipt
is not global scan deduplication. No historical finding closure or
release authorization is implied.

Tests cover asset/policy/revision mismatch, missing scope, overdue
policy, tampered report, nonconsumption on rejection, durable replay,
partial coverage, and evidence expiry/policy drift with findings retained.
The opt-in actual capture test additionally evaluates the retained real
Trivy output from an isolated synthetic lockfile scan. Independent
disposable ledgers are used only for separate test cases. No production
inventory or credentials are used. Rollback is a reviewed revert of the
bridge commit; retain consumed markers and original source branches.
