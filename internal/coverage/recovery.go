package coverage

import (
	"errors"
	"sort"
)

// RetestRequest is an independently authorized remediation-review claim.
// The remediation digest refers to a separately retained change record;
// this evaluator neither authenticates that record nor proves a fix.
type RetestRequest struct {
	AssetID                string
	Scope                  string
	OriginalEvidenceSHA256 string
	RetestEvidenceSHA256   string
	RemediationSHA256      string
	RemediatedAt           int64
}

type RetestReview struct {
	AssetID                    string   `json:"asset_id,omitempty"`
	Scope                      string   `json:"scope,omitempty"`
	OriginalEvidenceSHA256     string   `json:"original_evidence_sha256,omitempty"`
	RetestEvidenceSHA256       string   `json:"retest_evidence_sha256,omitempty"`
	RemediationSHA256          string   `json:"remediation_sha256,omitempty"`
	EvaluatedAt                int64    `json:"evaluated_at"`
	Disposition                string   `json:"disposition"`
	Authority                  string   `json:"authority"`
	Reasons                    []string `json:"reasons"`
	HistoricalReportedEvidence []string `json:"historical_reported_evidence"`
}

// ReviewRetest examines a complete independently trusted history, not a
// caller-selected pair. A candidate is not a finding closure or integrity
// restoration verdict. This deliberately leaves RecoverSnapshot unchanged.
func ReviewRetest(asset Asset, history []Evidence, req RetestRequest, now int64) (RetestReview, error) {
	out := RetestReview{EvaluatedAt: now, Disposition: "review_blocked", Authority: "retest_candidate_only_no_finding_closure", Reasons: []string{}, HistoricalReportedEvidence: []string{}}
	reject := func(code string) (RetestReview, error) {
		out.Reasons = append(out.Reasons, code)
		return out, errors.New("invalid recovery review input")
	}
	if _, err := Evaluate(Snapshot{Version: 1, Assets: []Asset{asset}, Evidence: []Evidence{}}, now); err != nil {
		return reject("invalid_enrollment")
	}
	if req.AssetID != asset.ID || !validScope(req.Scope) || !digest.MatchString(req.OriginalEvidenceSHA256) || !digest.MatchString(req.RetestEvidenceSHA256) || !digest.MatchString(req.RemediationSHA256) || req.OriginalEvidenceSHA256 == req.RetestEvidenceSHA256 || req.RemediatedAt <= 0 || req.RemediatedAt > now || history == nil || len(history) > MaxChecks {
		return reject("invalid_retest_request")
	}
	out.AssetID, out.Scope, out.OriginalEvidenceSHA256, out.RetestEvidenceSHA256, out.RemediationSHA256 = asset.ID, req.Scope, req.OriginalEvidenceSHA256, req.RetestEvidenceSHA256, req.RemediationSHA256
	var original, retest, latest Evidence
	seen := map[string]bool{}
	times := map[struct {
		scope string
		time  int64
	}]bool{}
	for _, e := range history {
		if seen[e.EvidenceSHA256] {
			return reject("duplicate_history")
		}
		seen[e.EvidenceSHA256] = true
		if _, err := Evaluate(Snapshot{Version: 1, Assets: []Asset{asset}, Evidence: []Evidence{e}}, now); err != nil {
			return reject("invalid_history")
		}
		k := struct {
			scope string
			time  int64
		}{e.Scope, e.ObservedAt}
		if times[k] {
			return reject("ambiguous_history")
		}
		times[k] = true
		if e.Scope != req.Scope {
			continue
		}
		if e.EvidenceSHA256 == req.OriginalEvidenceSHA256 {
			original = e
		}
		if e.EvidenceSHA256 == req.RetestEvidenceSHA256 {
			retest = e
		}
		if e.ObservedAt > latest.ObservedAt {
			latest = e
		}
		if e.Findings == "reported" {
			out.HistoricalReportedEvidence = append(out.HistoricalReportedEvidence, e.EvidenceSHA256)
		}
	}
	sort.Strings(out.HistoricalReportedEvidence)
	if original.EvidenceSHA256 == "" || retest.EvidenceSHA256 == "" {
		return reject("referenced_evidence_missing")
	}
	if original.Findings != "reported" {
		return reject("original_has_no_reported_findings")
	}
	if retest.EvidenceSHA256 != latest.EvidenceSHA256 {
		out.Reasons = append(out.Reasons, "retest_not_latest")
	}
	if original.ObservedAt >= req.RemediatedAt || req.RemediatedAt >= retest.ObservedAt {
		out.Reasons = append(out.Reasons, "remediation_chronology_invalid")
	}
	if original.PolicySHA256 != retest.PolicySHA256 {
		out.Reasons = append(out.Reasons, "assessment_policy_changed")
	}
	r, err := Evaluate(Snapshot{Version: 1, Assets: []Asset{asset}, Evidence: []Evidence{retest}}, now)
	if err != nil {
		return reject("invalid_retest")
	}
	for _, c := range r.Assets[0].Checks {
		if c.Scope != req.Scope {
			continue
		}
		if c.State != "current" {
			out.Reasons = append(out.Reasons, "retest_"+c.State)
		}
		if c.Outcome != "completed" {
			out.Reasons = append(out.Reasons, "retest_not_completed")
		}
		if c.Findings != "none_reported" {
			out.Reasons = append(out.Reasons, "retest_findings_not_clear")
		}
	}
	// A candidate for one original assessment cannot represent subsequent
	// reported findings that postdate that remediation.
	for _, e := range history {
		if e.Scope == req.Scope && e.Findings == "reported" && e.ObservedAt >= req.RemediatedAt {
			out.Reasons = append(out.Reasons, "reported_findings_after_remediation")
			break
		}
	}
	if len(out.Reasons) == 0 {
		out.Disposition = "candidate_for_independent_review"
	}
	return out, nil
}
