package advisory

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"

	"github.com/GoreeCloud/wardveil/internal/coverage"
)

func TestSignedFindingReview(t *testing.T) {
	first, a := findingFixture(t)
	next := first
	next.Evidence.ObservedAt += 20
	next.Evidence.ValidUntil += 60
	next.Evidence.EvidenceSHA256 = strings.Repeat("d", 64)
	next.ReportSHA256 = strings.Repeat("e", 64)
	next.Findings = append([]ComponentFinding{}, first.Findings[1:]...)
	now := next.Evidence.ObservedAt + 1
	h := []coverage.Evidence{first.Evidence, next.Evidence}
	details := []FindingAssessment{first, next}
	hash, err := FindingReviewHistoryDigest(a, h, details, now)
	if err != nil {
		t.Fatal(err)
	}
	reverse, err := FindingReviewHistoryDigest(a, []coverage.Evidence{h[1], h[0]}, []FindingAssessment{next, first}, now)
	if err != nil || reverse != hash {
		t.Fatal("history digest depends on order")
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	scanner, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tr := FindingReviewerTrust{PublicKey: pub, ScannerPublicKey: scanner, Active: true, AssetID: a.ID, PolicySHA256: a.PolicySHA256, NotBefore: now - 60, NotAfter: now + 60}
	c := FindingReviewClaim{"wardveil-finding-review", 1, a.ID, a.RevisionSHA256, a.PolicySHA256, first.Findings[0].ID, first.Evidence.EvidenceSHA256, next.Evidence.EvidenceSHA256, strings.Repeat("f", 64), hash, first.Evidence.ObservedAt + 1, now, now + 10}
	signed := func(c FindingReviewClaim) ([]byte, []byte) {
		t.Helper()
		raw, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		return raw, ed25519.Sign(key, raw)
	}
	raw, sig := signed(c)
	out, err := VerifyFindingReview(raw, sig, tr, a, h, details, now)
	if err != nil || out.Authority != "verified_development_review_only_no_finding_closure" {
		t.Fatalf("valid review rejected: %v", err)
	}
	for name, change := range map[string]func(*FindingReviewClaim){
		"other finding":    func(x *FindingReviewClaim) { x.FindingID = first.Findings[1].ID },
		"wrong asset":      func(x *FindingReviewClaim) { x.AssetID = strings.Repeat("2", 32) },
		"wrong policy":     func(x *FindingReviewClaim) { x.PolicySHA256 = strings.Repeat("9", 64) },
		"wrong revision":   func(x *FindingReviewClaim) { x.RevisionSHA256 = strings.Repeat("9", 64) },
		"wrong history":    func(x *FindingReviewClaim) { x.HistorySHA256 = strings.Repeat("9", 64) },
		"old retest":       func(x *FindingReviewClaim) { x.RetestEvidenceSHA256 = x.OriginalEvidenceSHA256 },
		"wrong chronology": func(x *FindingReviewClaim) { x.RemediatedAt = next.Evidence.ObservedAt },
		"expired":          func(x *FindingReviewClaim) { x.ExpiresAt = now },
		"future review":    func(x *FindingReviewClaim) { x.ReviewedAt = now + 1 },
		"wrong kind":       func(x *FindingReviewClaim) { x.Kind = "scanner-receipt" },
	} {
		t.Run(name, func(t *testing.T) {
			x := c
			change(&x)
			raw, sig := signed(x)
			if _, err := VerifyFindingReview(raw, sig, tr, a, h, details, now); err == nil {
				t.Fatal("invalid signed claim accepted")
			}
		})
	}
	for name, change := range map[string]func(*FindingReviewerTrust){
		"revoked":            func(x *FindingReviewerTrust) { x.Active = false },
		"scanner key reused": func(x *FindingReviewerTrust) { x.ScannerPublicKey = pub },
		"wrong reviewer key": func(x *FindingReviewerTrust) { x.PublicKey = scanner },
		"expired grant":      func(x *FindingReviewerTrust) { x.NotAfter = now },
	} {
		t.Run(name, func(t *testing.T) {
			x := tr
			change(&x)
			if _, err := VerifyFindingReview(raw, sig, x, a, h, details, now); err == nil {
				t.Fatal("invalid reviewer accepted")
			}
		})
	}
	altered := append(append([]byte{}, raw...), ' ')
	if _, err := VerifyFindingReview(altered, ed25519.Sign(key, altered), tr, a, h, details, now); err == nil {
		t.Fatal("noncanonical signed claim accepted")
	}
	if _, err := VerifyFindingReview(raw, sig, tr, a, h, details[:1], now); err == nil {
		t.Fatal("missing details accepted")
	}
	changed := append([]FindingAssessment{}, details...)
	changed[0].Findings = append([]ComponentFinding{}, changed[0].Findings...)
	changed[0].Findings[0].Severity = "CRITICAL"
	if _, err := VerifyFindingReview(raw, sig, tr, a, h, changed, now); err == nil {
		t.Fatal("modified history accepted")
	}
	// A valid component-level review must not turn a later empty scan into
	// an implicit closure of the original findings.
	emptyRetest := next
	emptyRetest.Evidence.Findings = "none_reported"
	emptyRetest.Findings = []ComponentFinding{}
	emptyHistory := []coverage.Evidence{first.Evidence, emptyRetest.Evidence}
	emptyDetails := []FindingAssessment{first, emptyRetest}
	emptyHash, err := FindingReviewHistoryDigest(a, emptyHistory, emptyDetails, now)
	if err != nil {
		t.Fatal(err)
	}
	c.HistorySHA256 = emptyHash
	raw, sig = signed(c)
	if _, err := VerifyFindingReview(raw, sig, tr, a, emptyHistory, emptyDetails, now); err != nil {
		t.Fatal("valid empty-retest review rejected")
	}
	if _, err := coverage.RecoverSnapshot([]coverage.Asset{a}, emptyHistory, now); err == nil {
		t.Fatal("review bypassed historical finding hold")
	}
	badSig := append([]byte{}, sig...)
	badSig[0] ^= 1
	if _, err := VerifyFindingReview(raw, badSig, tr, a, emptyHistory, emptyDetails, now); err == nil {
		t.Fatal("invalid signature accepted")
	}

}
