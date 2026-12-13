package advisory

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math"

	"github.com/GoreeCloud/wardveil/internal/coverage"
)

// DevelopmentCoverageBinding is independently authorized enrollment context.
// Neither the v1 receipt nor the report authenticates asset ID or policy ID.
// Callers must independently establish this mapping and select the policy.
type DevelopmentCoverageBinding struct {
	AssetID      string
	PolicySHA256 string
}

// ageDeadline is the first excluded second of an inclusive age limit.
// Saturate instead of wrapping if the input is near the int64 boundary.
func ageDeadline(observed, age int64) int64 {
	if observed > math.MaxInt64-age-1 {
		return math.MaxInt64
	}
	return observed + age + 1
}

// AdmitNPMCoverage verifies and consumes a receipt before returning a narrow
// npm-advisory record. It never grants broader dependency or compromise
// coverage. The caller owns authorized inventory, evidence retention and
// publication; a lost result after consumption is not automatically retried.
func (g *DurableDevelopmentReplayGuard) AdmitNPMCoverage(raw, wire, sig []byte, tr DevelopmentTrust, d VerifiedDevelopmentDatabase, o DevelopmentFreshnessObservation, p DevelopmentFreshnessPolicy, a coverage.Asset, b DevelopmentCoverageBinding) (coverage.Evidence, error) {
	e, err := prepareNPMCoverage(raw, wire, sig, tr, d, o, p, a, b)
	if err != nil {
		return coverage.Evidence{}, err
	}
	if err := g.persistCoverage(e, false); err != nil {
		return coverage.Evidence{}, err
	}
	return e, nil
}

// AdmitAndPersistNPMCoverage saves the scoped assessment and consumed
// claim identity in the same exclusive record. Use a dedicated enrolled
// coverage ledger; never mix marker-only and coverage admissions.
func (g *DurableDevelopmentReplayGuard) AdmitAndPersistNPMCoverage(raw, wire, sig []byte, tr DevelopmentTrust, d VerifiedDevelopmentDatabase, o DevelopmentFreshnessObservation, p DevelopmentFreshnessPolicy, a coverage.Asset, b DevelopmentCoverageBinding) (coverage.Evidence, error) {
	e, err := prepareNPMCoverage(raw, wire, sig, tr, d, o, p, a, b)
	if err != nil {
		return coverage.Evidence{}, err
	}
	if err := g.persistCoverage(e, true); err != nil {
		return coverage.Evidence{}, err
	}
	return e, nil
}

func prepareNPMCoverage(raw, wire, sig []byte, tr DevelopmentTrust, d VerifiedDevelopmentDatabase, o DevelopmentFreshnessObservation, p DevelopmentFreshnessPolicy, a coverage.Asset, b DevelopmentCoverageBinding) (coverage.Evidence, error) {
	var empty coverage.Evidence
	reject := errors.New("development coverage admission rejected")
	r, err := decodeFreshDevelopmentReceipt(wire, tr, o, p)
	if err != nil {
		return empty, err
	}
	if err := d.validateObservation(tr, o); err != nil {
		return empty, err
	}
	if a.ID != b.AssetID || a.PolicySHA256 != b.PolicySHA256 || a.RevisionSHA256 != r.SourceSHA256 {
		return empty, reject
	}
	// The current coverage interval must never extend past any underlying
	// receipt, scan freshness, database age or database update deadline.
	// Floor sub-second database expiry conservatively.
	deadline := min(r.ExpiresAt, d.nextUpdate.Unix(), ageDeadline(o.ScanCompletedAt, p.MaxScanAgeSeconds), ageDeadline(o.DatabaseUpdatedAt, p.MaxDatabaseAgeSeconds))
	message, err := r.signingBytes()
	if err != nil {
		return empty, err
	}
	sum := sha256.Sum256(message)
	e := coverage.Evidence{AssetID: a.ID, Scope: "npm-advisory", RevisionSHA256: r.SourceSHA256, PolicySHA256: a.PolicySHA256, EvidenceSHA256: hex.EncodeToString(sum[:]), ObservedAt: o.ScanCompletedAt, ValidUntil: deadline, Outcome: "completed", Findings: "none_reported"}
	// Validate the full enrolled policy and require current narrow coverage
	// before consuming a receipt. This prospective record is never exported.
	report, err := coverage.Evaluate(coverage.Snapshot{Version: 1, Assets: []coverage.Asset{a}, Evidence: []coverage.Evidence{e}}, tr.Now.Unix())
	if err != nil {
		return empty, reject
	}
	current := false
	for _, c := range report.Assets[0].Checks {
		if c.Scope == e.Scope && c.State == "current" {
			current = true
		}
	}
	if !current {
		return empty, reject
	}
	summary, err := VerifySignedDevelopmentReport(raw, r, sig, tr)
	if err != nil {
		return empty, err
	}
	if summary.Occurrences > 0 {
		e.Findings = "reported"
	}
	return e, nil
}
