package protection

import (
	"reflect"
	"strings"
	"testing"

	"github.com/GoreeCloud/wardveil/internal/coverage"
)

const now int64 = 1800000000

func fixture() (Policy, coverage.Snapshot) {
	a := coverage.Asset{ID: strings.Repeat("1", 32), RevisionSHA256: strings.Repeat("a", 64), PolicySHA256: strings.Repeat("b", 64), Required: []coverage.Requirement{{Scope: "npm-advisory", MaxAgeSeconds: 60}, {Scope: "compromise", MaxAgeSeconds: 30}}}
	p := Policy{"release", a}
	a.Required = append([]coverage.Requirement{}, a.Required...)
	s := coverage.Snapshot{Version: 1, Assets: []coverage.Asset{a}, Evidence: []coverage.Evidence{}}
	for _, r := range a.Required {
		s.Evidence = append(s.Evidence, coverage.Evidence{AssetID: a.ID, Scope: r.Scope, RevisionSHA256: a.RevisionSHA256, PolicySHA256: a.PolicySHA256, EvidenceSHA256: strings.Repeat("c", 64), ObservedAt: now - 20, ValidUntil: now + 60, Outcome: "completed", Findings: "none_reported"})
	}
	return p, s
}
func TestPreviewComplete(t *testing.T) {
	p, s := fixture()
	d, err := Evaluate(p, s, now)
	if err != nil || d.Disposition != "no_configured_evidence_blockers" || d.Authority != "preview_only_no_action_authority" || len(d.Reasons) != 0 {
		t.Fatalf("unexpected decision %+v %v", d, err)
	}
	s.Assets[0].Required[0], s.Assets[0].Required[1] = s.Assets[0].Required[1], s.Assets[0].Required[0]
	s.Evidence[0], s.Evidence[1] = s.Evidence[1], s.Evidence[0]
	again, err := Evaluate(p, s, now)
	if err != nil || !reflect.DeepEqual(d, again) {
		t.Fatal("order changed decision")
	}
}
func TestPreviewHolds(t *testing.T) {
	for _, c := range []struct {
		name    string
		change  func(*coverage.Snapshot)
		reasons []Reason
	}{
		{"missing compromise", func(s *coverage.Snapshot) { s.Evidence = s.Evidence[:1] }, []Reason{{"compromise", "missing_evidence"}}},
		{"expired", func(s *coverage.Snapshot) { s.Evidence[1].ValidUntil = now }, []Reason{{"compromise", "overdue_evidence"}}},
		{"stale age", func(s *coverage.Snapshot) { s.Evidence[1].ObservedAt = now - 31 }, []Reason{{"compromise", "overdue_evidence"}}},
		{"failed", func(s *coverage.Snapshot) { s.Evidence[1].Outcome = "failed"; s.Evidence[1].Findings = "unknown" }, []Reason{{"compromise", "assessment_failed"}}},
		{"inconclusive", func(s *coverage.Snapshot) { s.Evidence[1].Outcome = "inconclusive"; s.Evidence[1].Findings = "unknown" }, []Reason{{"compromise", "assessment_inconclusive"}}},
		{"reported", func(s *coverage.Snapshot) { s.Evidence[0].Findings = "reported" }, []Reason{{"npm-advisory", "reported_findings_require_review"}}},
		{"superseded finding", func(s *coverage.Snapshot) {
			s.Evidence[0].RevisionSHA256 = strings.Repeat("d", 64)
			s.Evidence[0].Findings = "reported"
		}, []Reason{{"npm-advisory", "superseded_evidence"}, {"npm-advisory", "reported_findings_require_review"}}},
		{"multiple", func(s *coverage.Snapshot) { s.Evidence = s.Evidence[:1]; s.Evidence[0].Findings = "reported" }, []Reason{{"compromise", "missing_evidence"}, {"npm-advisory", "reported_findings_require_review"}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			p, s := fixture()
			c.change(&s)
			d, err := Evaluate(p, s, now)
			if err != nil || d.Disposition != "would_hold" || !reflect.DeepEqual(d.Reasons, c.reasons) {
				t.Fatalf("wrong hold %+v %v", d, err)
			}
		})
	}
}
func TestPreviewInvalidOrSubstitutedPolicy(t *testing.T) {
	for _, c := range []struct {
		name, code string
		change     func(*Policy, *coverage.Snapshot)
	}{
		{"unknown action", "unsupported_action", func(p *Policy, s *coverage.Snapshot) { p.Action = "arbitrary" }},
		{"empty policy", "invalid_policy", func(p *Policy, s *coverage.Snapshot) { p.Asset.Required = nil }},
		{"wrong revision", "revision_or_policy_mismatch", func(p *Policy, s *coverage.Snapshot) { s.Assets[0].RevisionSHA256 = strings.Repeat("d", 64) }},
		{"wrong policy digest", "revision_or_policy_mismatch", func(p *Policy, s *coverage.Snapshot) { s.Assets[0].PolicySHA256 = strings.Repeat("d", 64) }},
		{"omit requirement", "required_checks_mismatch", func(p *Policy, s *coverage.Snapshot) {
			s.Assets[0].Required = s.Assets[0].Required[:1]
			s.Evidence = s.Evidence[:1]
		}},
		{"weaken age", "required_checks_mismatch", func(p *Policy, s *coverage.Snapshot) { s.Assets[0].Required[1].MaxAgeSeconds = 900 }},
		{"duplicate evidence", "invalid_snapshot", func(p *Policy, s *coverage.Snapshot) { s.Evidence = append(s.Evidence, s.Evidence[0]) }},
		{"unregistered", "asset_not_enrolled", func(p *Policy, s *coverage.Snapshot) { p.Asset.ID = strings.Repeat("2", 32) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			p, s := fixture()
			c.change(&p, &s)
			d, err := Evaluate(p, s, now)
			if err == nil || d.Disposition != "would_hold" || len(d.Reasons) != 1 || d.Reasons[0].Code != c.code {
				t.Fatalf("invalid input admitted %+v %v", d, err)
			}
		})
	}
}

func TestEvaluateHistoryCannotHidePriorFinding(t *testing.T) {
	p, s := fixture()
	old := s.Evidence[0]
	old.ObservedAt -= 5
	old.Findings = "reported"
	old.EvidenceSHA256 = strings.Repeat("e", 64)
	s.Evidence = append(s.Evidence, old)
	// Use unique references; the earlier fixture uses the same digest
	// for independent scopes, which history correctly refuses.
	s.Evidence[1].EvidenceSHA256 = strings.Repeat("d", 64)
	d, err := EvaluateHistory(p, s.Assets, s.Evidence, now)
	if err == nil || d.Disposition != "would_hold" || len(d.Reasons) != 1 || d.Reasons[0].Code != "history_review_required" {
		t.Fatal("historical finding bypassed preview")
	}
	d, err = EvaluateHistory(p, s.Assets, s.Evidence[:2], now)
	if err != nil || d.Disposition != "no_configured_evidence_blockers" {
		t.Fatal("complete no-findings history rejected")
	}
	d, err = EvaluateHistory(p, s.Assets, nil, now)
	if err == nil || d.Disposition != "would_hold" {
		t.Fatal("unavailable history accepted")
	}
}
