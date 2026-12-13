package coverage

import (
	"reflect"
	"strings"
	"testing"
)

func retestFixture() (Asset, []Evidence, RetestRequest) {
	a := asset("1", "npm-advisory", "compromise")
	old := record(a, "npm-advisory")
	old.ObservedAt = now - 50
	old.RevisionSHA256 = strings.Repeat("f", 64)
	old.Findings = "reported"
	latest := record(a, "npm-advisory")
	latest.ObservedAt = now - 10
	latest.EvidenceSHA256 = strings.Repeat("d", 64)
	req := RetestRequest{a.ID, "npm-advisory", old.EvidenceSHA256, latest.EvidenceSHA256, strings.Repeat("e", 64), now - 30}
	return a, []Evidence{old, latest}, req
}

func TestReviewRetestCandidateNeverClosesHistory(t *testing.T) {
	a, h, req := retestFixture()
	result, err := ReviewRetest(a, h, req, now)
	if err != nil || result.Disposition != "candidate_for_independent_review" || result.Authority != "retest_candidate_only_no_finding_closure" || len(result.HistoricalReportedEvidence) != 1 {
		t.Fatalf("unexpected review %+v %v", result, err)
	}
	reverse, err := ReviewRetest(a, []Evidence{h[1], h[0]}, req, now)
	if err != nil || !reflect.DeepEqual(reverse, result) {
		t.Fatal("history ordering changed review")
	}
	if _, err := RecoverSnapshot([]Asset{a}, h, now); err == nil {
		t.Fatal("review candidate bypassed historical finding hold")
	}
}
func TestReviewRetestBlocked(t *testing.T) {
	for _, c := range []struct {
		name, reason string
		change       func(*Asset, *[]Evidence, *RetestRequest)
	}{
		{"stale", "retest_overdue", func(a *Asset, h *[]Evidence, r *RetestRequest) { (*h)[1].ValidUntil = now }},
		{"revision mismatch", "retest_superseded", func(a *Asset, h *[]Evidence, r *RetestRequest) { a.RevisionSHA256 = strings.Repeat("8", 64) }},
		{"policy change", "assessment_policy_changed", func(a *Asset, h *[]Evidence, r *RetestRequest) { (*h)[0].PolicySHA256 = strings.Repeat("9", 64) }},
		{"bad chronology", "remediation_chronology_invalid", func(a *Asset, h *[]Evidence, r *RetestRequest) { r.RemediatedAt = (*h)[1].ObservedAt }},
		{"still reported", "retest_findings_not_clear", func(a *Asset, h *[]Evidence, r *RetestRequest) { (*h)[1].Findings = "reported" }},
		{"inconclusive", "retest_not_completed", func(a *Asset, h *[]Evidence, r *RetestRequest) {
			(*h)[1].Outcome = "inconclusive"
			(*h)[1].Findings = "unknown"
		}},
		{"not latest", "retest_not_latest", func(a *Asset, h *[]Evidence, r *RetestRequest) {
			e := (*h)[1]
			e.ObservedAt++
			e.EvidenceSHA256 = strings.Repeat("7", 64)
			*h = append(*h, e)
		}},
		{"new finding", "reported_findings_after_remediation", func(a *Asset, h *[]Evidence, r *RetestRequest) {
			e := (*h)[0]
			e.ObservedAt = now - 20
			e.EvidenceSHA256 = strings.Repeat("7", 64)
			*h = append(*h, e)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			a, h, r := retestFixture()
			c.change(&a, &h, &r)
			result, err := ReviewRetest(a, h, r, now)
			found := false
			for _, x := range result.Reasons {
				if x == c.reason {
					found = true
				}
			}
			if err != nil || result.Disposition != "review_blocked" || !found {
				t.Fatalf("wrong result %+v %v", result, err)
			}
		})
	}
}
func TestReviewRetestRejectsAmbiguity(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(*Asset, *[]Evidence, *RetestRequest)
	}{
		{"missing history", func(a *Asset, h *[]Evidence, r *RetestRequest) { *h = nil }},
		{"missing original", func(a *Asset, h *[]Evidence, r *RetestRequest) { *h = (*h)[1:] }},
		{"other asset", func(a *Asset, h *[]Evidence, r *RetestRequest) { (*h)[0].AssetID = strings.Repeat("2", 32) }},
		{"wrong scope", func(a *Asset, h *[]Evidence, r *RetestRequest) { r.Scope = "compromise" }},
		{"duplicate", func(a *Asset, h *[]Evidence, r *RetestRequest) { *h = append(*h, (*h)[0]) }},
		{"ambiguous time", func(a *Asset, h *[]Evidence, r *RetestRequest) {
			e := (*h)[0]
			e.EvidenceSHA256 = strings.Repeat("9", 64)
			*h = append(*h, e)
		}},
		{"missing remediation", func(a *Asset, h *[]Evidence, r *RetestRequest) { r.RemediationSHA256 = "" }},
		{"original no findings", func(a *Asset, h *[]Evidence, r *RetestRequest) { (*h)[0].Findings = "none_reported" }},
	} {
		t.Run(c.name, func(t *testing.T) {
			a, h, r := retestFixture()
			c.change(&a, &h, &r)
			result, err := ReviewRetest(a, h, r, now)
			if err == nil || result.Disposition != "review_blocked" {
				t.Fatal("invalid history admitted")
			}
		})
	}
}
