# Protection Gate — observe-only development evaluator

Protection Gate consumes the existing Coverage Map snapshot contract and
an independently configured action policy. It does not accept a caller's
assertion that coverage is complete. The evaluator recomputes the report
at the supplied trusted time and compares the selected enrollment's exact
asset, revision, policy digest and complete required scope/age set against
the separately supplied policy. Scope order is immaterial; removal or
weakening of required checks fails closed even if a digest is unchanged.

Supported action labels are file-intake, deployment, release and
integration-access. The trusted policy provider must choose the entire
approved set of applicable checks for the particular action. These labels
do not encode universal mandatory scope lists; selecting policy, authenticating
policy bytes and binding an action to its correct policy remain external
responsibilities. Never use a requester's policy or invent an exception.

The result has one of two dispositions:
- would_hold: missing, overdue, superseded, failed or inconclusive evidence,
  reported findings requiring review, or invalid input. Invalid input
  additionally returns an error and a sanitized reason.
- no_configured_evidence_blockers: all supplied required checks are current
  and completed and none has reported findings. Not clearance or permission.

All decisions carry preview_only_no_action_authority. Reasons are deterministic
by scope and distinguish freshness from findings. Stale/superseded reported
findings continue to require review. Because the current inventory carries
only the selected latest record per scope, it cannot establish that earlier
findings are resolved. The evaluator deliberately holds on any reported
finding pending independent review; severity, remediation, exceptions and
risk acceptance require a separately qualified lifecycle, not a bypass.

No listener, action execution, release admission, key, authentication,
persistence, external call or data modification is introduced. The pure
Go interface assumes immutable inputs supplied by the authorized caller.
Policy and evidence authentication, trusted time, complete asset inventory,
atomic action binding and revalidation, ownership, audit retention and
Identity integration remain prerequisites for enforcement. No MIPS
qualification is implied: UI, Mesh, Identity, Open Sync, Wardveil and
GoreeShield operational integration remain outstanding; this is Wardveil
source functionality only. Rollback by reviewed source revert, preserving
existing evidence and original draft branches.

Tests cover valid previews, missing/stale/failed/inconclusive evidence,
reported findings, revision/policy mismatch, policy scope removal and
age weakening, ambiguous records, unsupported actions and deterministic
ordering. The opt-in captured scanner test uses the actual retained
synthetic Trivy report to verify a hold for reported findings and the
missing compromise scope; no new live scan or real action.
