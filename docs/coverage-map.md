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

## Persistent npm assessment history — Linux development candidate

AdmitAndPersistNPMCoverage is the opt-in durable inventory path. It
validates the same signed/database-fresh receipt and independently
authorized asset/policy mapping as AdmitNPMCoverage, then stores the
bounded derived evidence and consumed canonical-claim identity in one
exclusive private journal record. There is no separate publication step
that must succeed before the evidence is recoverable. Existing
AdmitNPMCoverage and receipt-only methods remain marker-only compatibility
paths. A dedicated, operator-provisioned ledger is required: the first
entry selects its mode; marker-only and coverage records cannot mix.
Never switch to a new ledger to bypass replay history; no migration of
existing marker-only history is provided.

Records use the existing claim-digest .consumed filename and canonical
version-1 JSON (at most 1024 bytes); no raw report, signing key or path is
stored. Opaque asset IDs, revision/policy digests, timestamps and outcome
remain private operational metadata. Each successful append synchronizes
the file and directory using the shared journal implementation. The
same bounded directory lock protects admission and recovery. Existing
records are checked before new admissions; full capacity, corruption,
mixed modes and contention fail closed. This increases per-admission
local I/O linearly with history size; performance at maximum capacity
is not yet qualified.

ReadCoverageHistory returns the complete validated coverage-mode history
from the pinned directory, synchronizing recovered file descriptors and
directory before returning. Unknown, malformed, unsafe or incomplete
entries reject the entire read; they are not treated as missing evidence.
Recovery can read a complete record after the original return value
was lost, but does not retry consumption. No crash or power-loss fault
injection has qualified the filesystem contract. The ledger must be
protected from deletion, replacement, rollback and unauthorized writers;
canonical format and filename matching are not cryptographic
authentication of recovered content. Use qualified local Linux storage
for this development filesystem contract, not unqualified shared/network
storage; production placement must separately qualify the shared-storage
requirement or a justified local exception.

RecoverSnapshot selects the latest observation per enrolled asset/scope
from the complete history, rejects duplicate evidence references and
ambiguous timestamps, and refuses out-of-policy history rather than
silently discard it. If an earlier record reported findings but the
latest does not, projection returns an error until a separately qualified
finding-resolution mechanism exists. No historical finding is closed by
a no-findings scan. Retain history for review. This is conservative:
legitimate retests or policy scope removal may require manual review.
Callers must propagate read/projection errors as a hold and may not
replace unavailable history with an empty snapshot. The original
supplied-record evaluator remains available but does not establish
historical completeness. Enrollment remains externally supplied; no
automatic asset discovery, operational persistence deployment, multi-host
coordination, retention, key lifecycle or release authority is provided.
Rollback by reviewed source revert; do not reset, delete or convert
consumed records without a separate approved recovery/migration design.

Tests cover signed admission, reopen/recovery, replay, canonical schema
and filename matching, mode isolation, truncated entries, nonconsumption
on invalid reports, deterministic history selection, ambiguous records
and preservation of reported findings. The retained actual Trivy capture
test now reopens the persisted coverage ledger, reconstructs the snapshot
and verifies the Protection Gate hold with six occurrences and missing
compromise coverage. No new scan or production ledger is used.
