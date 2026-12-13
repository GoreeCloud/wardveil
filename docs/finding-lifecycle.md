# Component finding history — development candidate

PreviewNPMFindings validates the existing signed, database-fresh receipt
and scoped coverage enrollment before deriving component-level advisory
groups. This is a read-only preview, not admission or persistence.
The caller must separately admit the same exact coverage record, retain
and authenticate the complete detail, and match it to the recovered
coverage history. No automatic finding closure or enforcement is provided.

The narrow supported input is Trivy schema-2 filesystem/npm with unique
relative lockfile targets (package-lock.json or npm-shrinkwrap.json),
bounded npm package names, versions and exact name@version package IDs.
Unsupported target paths or package formats fail closed for the preview;
the existing aggregate advisory interface is unchanged. IDs are SHA-256
of a versioned canonical tuple of opaque enrolled asset ID, relative
lockfile target, package name, installed version and advisory ID.
Different installed versions or lockfile targets remain distinct;
severity and source revision do not change group identity. Duplicate
identical component/advisory rows count as occurrences; retain highest
reported severity, not individual dependency-node identities or every
row's severity. No raw package name, version or path is emitted. Plain
hash identifiers are not anonymization or cryptographic authentication;
protect them as private operational data.

TrackNPMFindings requires an independently trusted complete coverage
history for one asset and exact matching detailed assessments for every
npm-advisory record. It rejects missing, duplicate, malformed and
mismatched observations, requires unique timestamps for npm assessments,
and bounds processing to 128 detailed assessments and 16384 total
groups, each with the existing 4096 reported-row limit. It reports
first/last observation time, last evidence digest, last reported severity
and count of assessments reporting each group. A group absent from the
latest assessment remains not_reported_in_latest_review_required.
Reported_in_latest means latest observed report, not current freshness
or confirmed vulnerability. No identity mapping across package upgrades,
aliases or renamed paths; disappearance never proves remediation.
Other assessment scopes remain in Coverage Map and are not analyzed
for component identities.

The detailed assessments are caller-supplied records; matching coverage
digests does not authenticate their contents or prove that none were
omitted. There is no durable finding-detail publication, authenticated
reviewer, approved remediation linkage, finding-level closure or
resolution-based policy exception. Recovery Check and Protection Gate
continue to retain existing conservative hold behavior. A future
qualified persistent finding detail and resolution design must not
weaken replay or historical coverage protection.

Synthetic tests distinguish installed versions, count repeated rows,
check stable identity across severity changes, reject invalid component
identity and tampering, require matching history and preserve absence
as review required. The opt-in retained actual Trivy report test derives
six component groups, matches the admitted and recovered coverage record,
and tracks all six without closure. No new live scan or production
inventory. Rollback by reviewed source revert; retain existing journals.
