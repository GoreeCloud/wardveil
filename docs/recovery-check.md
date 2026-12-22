# Recovery Check — retest review candidate

Recovery Check links an original reported assessment, a separately retained
remediation record, and the latest assessment for an enrolled asset/scope.
It is a pure Go development evaluator over independently trusted complete
asset history. The caller supplies trusted time, enrollment, the remediation
digest and time, and exact original/retest evidence references. History
must include every record for that asset; unrelated assets, unenrolled
scopes, duplicate references and ambiguous same-scope times reject.

ReviewRetest requires original reported findings, strictly increasing
original/remediation/retest times, unchanged assessment policy between
original and retest, latest retest bound to the currently enrolled revision
and policy, current freshness, completed result and none_reported findings.
A reported finding at or after remediation blocks the candidate.
Reasons are deterministic; historical reported evidence references are
retained. A successful result is candidate_for_independent_review with
retest_candidate_only_no_finding_closure authority. Invalid inputs and
unmet requirements are review_blocked. Neither result closes findings.

A digest reference does not authenticate remediation content, prove
restored integrity, establish scanner execution or prove that all
individual vulnerabilities were fixed. Aggregate assessment records lack
individual finding identities and remediation dispositions. Independent
finding-level review, authenticated reviewer authorization and durable
resolution evidence are prerequisites to actual closure. No automatic
exceptions or release authorizations are introduced.

Protection Gate's EvaluateHistory entry point projects complete history
through RecoverSnapshot. If projection fails, it returns would_hold with
history_review_required and an error, never silently falls back to latest
records. ReviewRetest has no side effect on the journal or projection.
The existing snapshot preview is still supplied-record-only and cannot
establish historical completeness.

No production integration, signing keys, live asset changes, external
calls, new dependencies or actual finding closures are introduced. Tests
use synthetic histories, including a successful candidate and negative
cases for stale, superseded, inconclusive, later findings, scope mismatch,
missing remediation, duplicate records and timestamp ambiguity. A reviewed
source revert is sufficient for rollback; preserve original journal records.
