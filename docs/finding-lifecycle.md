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

## Durable component detail — Linux development candidate

AdmitAndPersistNPMFindings is a separate opt-in journal mode. It performs
the same signed receipt, independent database/freshness and enrollment
checks as PreviewNPMFindings, then creates one exclusive private record
containing the coverage record, report digest, component groups and
consumed claim identity. No raw package names, versions, lockfile paths,
reports or signing keys are stored. The record uses version 2 canonical
JSON and the existing claim-digest .consumed name. The same descriptor,
directory lock, exclusive-create and file/directory synchronization
boundary applies. ReadFindingHistory validates and synchronizes the
complete ledger, returning no partial history on corruption or contention.

The detailed mode is bounded to 128 records per pre-provisioned ledger,
1 MiB per record, 4096 reported rows per assessment and 16384 total
component groups. Admission validates existing records before writing;
full capacity or invalid/mixed formats deny admission. The existing
marker-only and version-1 aggregate-coverage modes remain unchanged
on their own ledgers. Neither can read or append to a nonempty detailed
ledger; the detail reader refuses their records. The first entry selects
the mode; an empty directory does not attest historical completeness.
No migration, pruning, reset or ledger replacement is authorized.
Never switch directories to bypass existing replay history.

The recovered detail records include their coverage evidence. The caller
must select the complete authorized per-asset history and evaluate it
with TrackNPMFindings and the existing history-aware Coverage Map and
Protection Gate contracts. Canonical JSON checks are not authentication
of stored content. The operator must protect directory identity and
contents from unauthorized writers, deletion, substitution and rollback.
No live storage, distributed coordination, power-loss fault injection,
capacity-performance qualification, independent attestation or finding
closure is introduced. Retests do not clear findings. Production
placement must qualify shared storage or a necessary local exception.
Non-Linux builds fail closed. Rollback is a reviewed source revert;
preserve all existing consumed records and do not downgrade a detail
ledger to an aggregate or marker-only mode.

Tests verify complete reopen/recovery, exact detail matching, report
tampering, replay, mode isolation, canonical schema, truncation and
private output. The retained actual synthetic Trivy capture independently
passed detail-mode persistence and recovery for all six finding groups,
with the previous Protection Gate hold preserved. No new live scan.
