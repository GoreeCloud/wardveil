package advisory

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"

	"github.com/GoreeCloud/wardveil/internal/coverage"
)

// FindingReviewClaim is an application-specific signed review assertion.
// It never authorizes closure, changes a journal, or overrides a hold.
type FindingReviewClaim struct {
	Kind                   string `json:"kind"`
	Version                int    `json:"version"`
	AssetID                string `json:"asset_id"`
	RevisionSHA256         string `json:"revision_sha256"`
	PolicySHA256           string `json:"policy_sha256"`
	FindingID              string `json:"finding_id"`
	OriginalEvidenceSHA256 string `json:"original_evidence_sha256"`
	RetestEvidenceSHA256   string `json:"retest_evidence_sha256"`
	RemediationSHA256      string `json:"remediation_sha256"`
	HistorySHA256          string `json:"history_sha256"`
	RemediatedAt           int64  `json:"remediated_at"`
	ReviewedAt             int64  `json:"reviewed_at"`
	ExpiresAt              int64  `json:"expires_at"`
}

// FindingReviewerTrust comes only from independent trusted configuration.
// Active, scope and validity must be derived from current authorization,
// not supplied by a request or a scanner. No live Identity lookup exists.
type FindingReviewerTrust struct {
	PublicKey        ed25519.PublicKey
	ScannerPublicKey ed25519.PublicKey
	Active           bool
	AssetID          string
	PolicySHA256     string
	NotBefore        int64
	NotAfter         int64
}

type VerifiedFindingReview struct {
	Claim             FindingReviewClaim `json:"claim"`
	ReviewSHA256      string             `json:"review_sha256"`
	ReviewerKeySHA256 string             `json:"reviewer_key_sha256"`
	Authority         string             `json:"authority"`
}

// FindingReviewHistoryDigest binds both the coverage records and detailed
// observations, independently of ordering. It validates complete supplied
// history first. A digest does not authenticate the underlying records.
func FindingReviewHistoryDigest(a coverage.Asset, h []coverage.Evidence, details []FindingAssessment, now int64) (string, error) {
	if _, err := TrackNPMFindings(a, h, details, now); err != nil {
		return "", err
	}
	records := append([]coverage.Evidence{}, h...)
	sort.Slice(records, func(i, j int) bool { return records[i].EvidenceSHA256 < records[j].EvidenceSHA256 })
	sorted := append([]FindingAssessment{}, details...)
	for i := range sorted {
		sorted[i].Findings = append([]ComponentFinding{}, sorted[i].Findings...)
		sort.Slice(sorted[i].Findings, func(j, k int) bool { return sorted[i].Findings[j].ID < sorted[i].Findings[k].ID })
	}
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Evidence.EvidenceSHA256 < sorted[j].Evidence.EvidenceSHA256 })
	raw, err := json.Marshal(struct {
		Coverage []coverage.Evidence `json:"coverage"`
		Details  []FindingAssessment `json:"details"`
	}{records, sorted})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// VerifyFindingReview verifies a detached standard Ed25519 signature over
// exact canonical JSON, with the reviewer key independently pinned and
// different from the independently pinned scanner key. The signed kind
// separates this application record from other signed document types.
// The verified result is review evidence only, never a permission.
func VerifyFindingReview(raw, sig []byte, tr FindingReviewerTrust, a coverage.Asset, h []coverage.Evidence, details []FindingAssessment, now int64) (VerifiedFindingReview, error) {
	var empty VerifiedFindingReview
	reject := errors.New("finding review rejected")
	if len(raw) == 0 || len(raw) > 2048 || len(sig) != ed25519.SignatureSize || len(tr.PublicKey) != ed25519.PublicKeySize || len(tr.ScannerPublicKey) != ed25519.PublicKeySize || bytes.Equal(tr.PublicKey, tr.ScannerPublicKey) || !tr.Active || tr.NotBefore <= 0 || tr.NotAfter <= tr.NotBefore || now < tr.NotBefore || now >= tr.NotAfter || !ed25519.Verify(tr.PublicKey, raw, sig) {
		return empty, reject
	}
	var c FindingReviewClaim
	if json.Unmarshal(raw, &c) != nil {
		return empty, reject
	}
	canon, err := json.Marshal(c)
	if err != nil || !bytes.Equal(raw, canon) || c.Kind != "wardveil-finding-review" || c.Version != 1 || c.AssetID != a.ID || c.AssetID != tr.AssetID || c.RevisionSHA256 != a.RevisionSHA256 || c.PolicySHA256 != a.PolicySHA256 || c.PolicySHA256 != tr.PolicySHA256 || c.ReviewedAt < tr.NotBefore || c.ReviewedAt > now || c.ExpiresAt <= now || c.ExpiresAt > tr.NotAfter || c.ExpiresAt-c.ReviewedAt > 900 || c.RemediatedAt <= 0 || !trivyDigest.MatchString(c.FindingID) || !trivyDigest.MatchString(c.OriginalEvidenceSHA256) || !trivyDigest.MatchString(c.RetestEvidenceSHA256) || !trivyDigest.MatchString(c.RemediationSHA256) || !trivyDigest.MatchString(c.HistorySHA256) {
		return empty, reject
	}
	historyDigest, err := FindingReviewHistoryDigest(a, h, details, now)
	if err != nil || historyDigest != c.HistorySHA256 {
		return empty, reject
	}
	tracked, err := TrackNPMFindings(a, h, details, now)
	if err != nil {
		return empty, reject
	}
	matched := false
	for _, f := range tracked {
		if f.ID == c.FindingID && f.LastEvidenceSHA256 == c.OriginalEvidenceSHA256 && f.State == "not_reported_in_latest_review_required" {
			matched = true
		}
	}
	if !matched {
		return empty, reject
	}
	var original, latest coverage.Evidence
	for _, e := range h {
		if e.Scope != "npm-advisory" {
			continue
		}
		if e.EvidenceSHA256 == c.OriginalEvidenceSHA256 {
			original = e
		}
		if e.ObservedAt > latest.ObservedAt {
			latest = e
		}
	}
	if original.ObservedAt <= 0 || original.PolicySHA256 != a.PolicySHA256 || latest.EvidenceSHA256 != c.RetestEvidenceSHA256 || original.ObservedAt >= c.RemediatedAt || c.RemediatedAt >= latest.ObservedAt || latest.ObservedAt > c.ReviewedAt || c.ExpiresAt > latest.ValidUntil {
		return empty, reject
	}
	report, err := coverage.Evaluate(coverage.Snapshot{Version: 1, Assets: []coverage.Asset{a}, Evidence: []coverage.Evidence{latest}}, now)
	if err != nil {
		return empty, reject
	}
	current := false
	for _, check := range report.Assets[0].Checks {
		if check.Scope == "npm-advisory" && check.State == "current" && check.Outcome == "completed" {
			current = true
		}
	}
	if !current {
		return empty, reject
	}
	// Other findings may remain. A component review is not an aggregate
	// no-findings verdict or proof that remediation actually occurred.
	reviewSum := sha256.Sum256(raw)
	keySum := sha256.Sum256(tr.PublicKey)
	return VerifiedFindingReview{c, hex.EncodeToString(reviewSum[:]), hex.EncodeToString(keySum[:]), "verified_development_review_only_no_finding_closure"}, nil
}
