package coverage

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

const now int64 = 1800000000

var rev = strings.Repeat("a", 64)
var policy = strings.Repeat("b", 64)
var evidenceDigest = strings.Repeat("c", 64)

func asset(id string, scopes ...string) Asset {
	a := Asset{ID: strings.Repeat(id, 32), RevisionSHA256: rev, PolicySHA256: policy}
	for _, s := range scopes {
		a.Required = append(a.Required, Requirement{s, 60})
	}
	return a
}
func record(a Asset, scope string) Evidence {
	return Evidence{a.ID, scope, a.RevisionSHA256, a.PolicySHA256, evidenceDigest, now - 60, now + 60, "completed", "none_reported"}
}
func TestCoverageClassification(t *testing.T) {
	a, b, c, d, e, f := asset("1", "malware"), asset("2", "npm-advisory", "compromise"), asset("3", "integrity"), asset("4", "configuration", "malware"), asset("5", "npm-advisory"), asset("6", "recovery")
	eb, ec, ed, ed2, ee, ef := record(b, "npm-advisory"), record(c, "integrity"), record(d, "configuration"), record(d, "malware"), record(e, "npm-advisory"), record(f, "recovery")
	ec.ObservedAt--
	ec.Findings = "reported"
	ed.Outcome = "inconclusive"
	ed.Findings = "unknown"
	ed2.ValidUntil = now
	ee.Findings = "reported"
	ef.RevisionSHA256 = strings.Repeat("d", 64)
	ef.Findings = "reported"
	s := Snapshot{1, []Asset{f, e, d, c, b, a}, []Evidence{ef, ee, ed2, ed, ec, eb}}
	r, err := Evaluate(s, now)
	if err != nil {
		t.Fatal(err)
	}
	if r.Counts != (Counts{Unknown: 1, Partial: 2, Overdue: 1, Failing: 1, Assessed: 1, WithReportedFindings: 3}) {
		t.Fatalf("counts %+v", r.Counts)
	}
	states := []string{"unknown", "partial", "overdue", "failing", "assessed", "partial"}
	for i, want := range states {
		if r.Assets[i].State != want {
			t.Fatalf("asset %d got %s want %s", i, r.Assets[i].State, want)
		}
	}
	if r.Assets[3].Checks[1].State != "overdue" || r.Assets[5].Checks[0].State != "superseded" || !r.Assets[5].ReportedFindings {
		t.Fatal("individual gaps or historical findings hidden")
	}
	if r.Assets[1].Checks[0].State != "missing" || r.Assets[4].Checks[0].Findings != "reported" {
		t.Fatal("missing compromise or reported finding lost")
	}
	if r.Authority != "supplied_records_only_no_security_verdict" {
		t.Fatal("authority drift")
	}
	// Determinism despite inventory/evidence order.
	for i, j := 0, len(s.Assets)-1; i < j; i, j = i+1, j-1 {
		s.Assets[i], s.Assets[j] = s.Assets[j], s.Assets[i]
	}
	for i, j := 0, len(s.Evidence)-1; i < j; i, j = i+1, j-1 {
		s.Evidence[i], s.Evidence[j] = s.Evidence[j], s.Evidence[i]
	}
	again, err := Evaluate(s, now)
	if err != nil || !reflect.DeepEqual(r, again) {
		t.Fatal("nondeterministic report")
	}
}
func TestCoverageRejectsInvalid(t *testing.T) {
	a := asset("1", "npm-advisory")
	cases := map[string]func(*Snapshot){
		"empty inventory":        func(s *Snapshot) { s.Assets = nil },
		"missing evidence array": func(s *Snapshot) { s.Evidence = nil },
		"empty required":         func(s *Snapshot) { s.Assets[0].Required = nil },
		"duplicate asset":        func(s *Snapshot) { s.Assets = append(s.Assets, s.Assets[0]) },
		"duplicate requirement":  func(s *Snapshot) { s.Assets[0].Required = append(s.Assets[0].Required, s.Assets[0].Required[0]) },
		"duplicate record":       func(s *Snapshot) { s.Evidence = append(s.Evidence, s.Evidence[0]) },
		"unenrolled":             func(s *Snapshot) { s.Evidence[0].AssetID = strings.Repeat("2", 32) },
		"wrong scope":            func(s *Snapshot) { s.Evidence[0].Scope = "dependency-vulnerability" },
		"zero age":               func(s *Snapshot) { s.Assets[0].Required[0].MaxAgeSeconds = 0 },
		"unbounded age":          func(s *Snapshot) { s.Assets[0].Required[0].MaxAgeSeconds = MaxAgeSeconds + 1 },
		"raw identifier":         func(s *Snapshot) { s.Assets[0].ID = "/private/path" },
		"future evidence":        func(s *Snapshot) { s.Evidence[0].ObservedAt = now + 1 },
		"invalid expiry":         func(s *Snapshot) { s.Evidence[0].ValidUntil = s.Evidence[0].ObservedAt },
		"invalid outcome":        func(s *Snapshot) { s.Evidence[0].Outcome = "clean" },
		"failed no findings":     func(s *Snapshot) { s.Evidence[0].Outcome = "failed" },
		"complete unknown":       func(s *Snapshot) { s.Evidence[0].Findings = "unknown" },
		"wrong hash":             func(s *Snapshot) { s.Evidence[0].EvidenceSHA256 = "x" },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			s := Snapshot{1, []Asset{asset("1", "npm-advisory")}, []Evidence{record(a, "npm-advisory")}}
			change(&s)
			r, err := Evaluate(s, now)
			if err == nil || r.Assets != nil {
				t.Fatal("invalid snapshot admitted")
			}
		})
	}
}
func TestCoveragePolicyDriftAndExactExpiry(t *testing.T) {
	a := asset("1", "npm-advisory")
	e := record(a, "npm-advisory")
	for _, scenario := range []struct {
		name, state string
		change      func(*Evidence)
	}{
		{"age boundary", "assessed", func(*Evidence) {}},
		{"expiry boundary", "overdue", func(e *Evidence) { e.ValidUntil = now }},
		{"policy drift", "partial", func(e *Evidence) { e.PolicySHA256 = strings.Repeat("d", 64) }},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			x := e
			scenario.change(&x)
			r, err := Evaluate(Snapshot{1, []Asset{a}, []Evidence{x}}, now)
			if err != nil || r.Assets[0].State != scenario.state {
				t.Fatal("wrong boundary classification")
			}
		})
	}
}
func TestDecodeStrictSnapshot(t *testing.T) {
	a := asset("1", "npm-advisory")
	b, err := json.Marshal(Snapshot{1, []Asset{a}, []Evidence{record(a, "npm-advisory")}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decode(b); err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for name, bad := range map[string][]byte{
		"top alias":        []byte(strings.Replace(s, `"version":1`, `"Version":1`, 1)),
		"top duplicate":    []byte(strings.Replace(s, `"version":1`, `"version":1,"version":1`, 1)),
		"nested duplicate": []byte(strings.Replace(s, `"scope":"npm-advisory"`, `"scope":"npm-advisory","SCOPE":"malware"`, 1)),
		"nested unknown":   []byte(strings.Replace(s, `"max_age_seconds":60`, `"max_age_seconds":60,"extra":1`, 1)),
		"nested null":      []byte(strings.Replace(s, `"max_age_seconds":60`, `"max_age_seconds":null`, 1)),
		"evidence alias":   []byte(strings.Replace(s, `"outcome"`, `"Outcome"`, 1)),
		"trailing":         append(append([]byte{}, b...), []byte("{}")...),
		"utf8":             append(append([]byte{}, b...), 0xff),
		"large":            []byte(strings.Repeat(" ", MaxSnapshotBytes+1)),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Decode(bad); err == nil {
				t.Fatal("invalid wire admitted")
			}
		})
	}
}
func TestCoverageMaximumAssets(t *testing.T) {
	s := Snapshot{Version: 1, Assets: make([]Asset, MaxAssets+1), Evidence: []Evidence{}}
	if _, err := Evaluate(s, now); err == nil {
		t.Fatal("oversized inventory accepted")
	}
}
