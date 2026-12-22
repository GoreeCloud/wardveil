//go:build linux

package advisory

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/GoreeCloud/wardveil/internal/coverage"
)

func TestTrustProofCoverageAdmission(t *testing.T) {
	raw, r, tr, key := replayFixture(t)
	raw = []byte(strings.Replace(string(raw), `"Vulnerabilities":[]`, `"Vulnerabilities":[{"VulnerabilityID":"NSWG-ECO-516","Severity":"HIGH"}]`, 1))
	r.Scope = developmentAdvisoryScope
	r.ReportSHA256 = fmt.Sprintf("%x", sha256.Sum256(raw))
	metadata, db, pins := databaseFixture(t, tr.Now)
	d, err := VerifyDevelopmentDatabase(metadata, bytes.NewReader(db), pins, tr.Now)
	if err != nil {
		t.Fatal(err)
	}
	r.DatabaseSHA256 = pins.DatabaseSHA256
	tr.DatabaseSHA256 = pins.DatabaseSHA256
	wire, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	sig := replaySign(t, r, key)
	o, err := d.Observation(raw, r.SourceSHA256, r.ScannerSHA256, tr.Now.Add(-30*time.Second), tr.Now.Add(-10*time.Second), tr.Now)
	if err != nil {
		t.Fatal(err)
	}
	p := DevelopmentFreshnessPolicy{MaxScanAgeSeconds: 30, MaxDatabaseAgeSeconds: 600}
	a := coverage.Asset{ID: strings.Repeat("1", 32), RevisionSHA256: r.SourceSHA256, PolicySHA256: strings.Repeat("e", 64), Required: []coverage.Requirement{{Scope: "npm-advisory", MaxAgeSeconds: 60}, {Scope: "compromise", MaxAgeSeconds: 60}, {Scope: "dependency-vulnerability", MaxAgeSeconds: 60}}}
	b := DevelopmentCoverageBinding{AssetID: a.ID, PolicySHA256: a.PolicySHA256}
	dir := filepath.Join(t.TempDir(), "ledger")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	g, err := OpenDurableDevelopmentReplayGuard(dir, 1)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*coverage.Asset, *DevelopmentCoverageBinding){
		"wrong enrolled asset": func(a *coverage.Asset, b *DevelopmentCoverageBinding) { b.AssetID = strings.Repeat("2", 32) },
		"wrong policy":         func(a *coverage.Asset, b *DevelopmentCoverageBinding) { b.PolicySHA256 = strings.Repeat("f", 64) },
		"wrong source":         func(a *coverage.Asset, b *DevelopmentCoverageBinding) { a.RevisionSHA256 = strings.Repeat("f", 64) },
		"wrong scope": func(a *coverage.Asset, b *DevelopmentCoverageBinding) {
			a.Required = []coverage.Requirement{{Scope: "dependency-vulnerability", MaxAgeSeconds: 60}}
		},
		"overdue for asset policy": func(a *coverage.Asset, b *DevelopmentCoverageBinding) {
			a.Required = []coverage.Requirement{{Scope: "npm-advisory", MaxAgeSeconds: 9}}
		},
		"invalid asset policy": func(a *coverage.Asset, b *DevelopmentCoverageBinding) { a.Required = append(a.Required, a.Required[0]) },
	} {
		t.Run(name, func(t *testing.T) {
			x, y := a, b
			change(&x, &y)
			if e, err := g.AdmitNPMCoverage(raw, wire, sig, tr, d, o, p, x, y); err == nil || e != (coverage.Evidence{}) {
				t.Fatal("invalid binding admitted")
			}
		})
	}
	changed := append(append([]byte{}, raw...), ' ')
	if _, err := g.AdmitNPMCoverage(changed, wire, sig, tr, d, o, p, a, b); err == nil {
		t.Fatal("tampered report admitted")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatal("invalid attempts consumed capacity")
	}
	e, err := g.AdmitNPMCoverage(raw, wire, sig, tr, d, o, p, a, b)
	if err != nil {
		t.Fatal(err)
	}
	if e.Scope != "npm-advisory" || e.Findings != "reported" || e.ObservedAt != o.ScanCompletedAt || e.ValidUntil != o.ScanCompletedAt+31 {
		t.Fatalf("unexpected evidence: %+v", e)
	}
	s := coverage.Snapshot{Version: 1, Assets: []coverage.Asset{a}, Evidence: []coverage.Evidence{e}}
	report, err := coverage.Evaluate(s, tr.Now.Unix())
	if err != nil || report.Counts.Partial != 1 || report.Counts.WithReportedFindings != 1 || report.Assets[0].Checks[0].State != "missing" || report.Assets[0].Checks[1].State != "missing" || report.Assets[0].Checks[2].State != "current" {
		t.Fatal("coverage incorrectly promoted")
	}
	report, err = coverage.Evaluate(s, e.ValidUntil)
	if err != nil || report.Counts.Overdue != 1 || report.Counts.WithReportedFindings != 1 {
		t.Fatal("expiration hid finding")
	}
	s.Assets[0].PolicySHA256 = strings.Repeat("f", 64)
	report, err = coverage.Evaluate(s, tr.Now.Unix())
	if err != nil || report.Assets[0].Checks[2].State != "superseded" || report.Counts.WithReportedFindings != 1 {
		t.Fatal("policy drift hid finding")
	}
	reopened, err := OpenDurableDevelopmentReplayGuard(dir, 1)
	if err != nil {
		t.Fatal(err)
	}
	if e, err := reopened.AdmitNPMCoverage(raw, wire, sig, tr, d, o, p, a, b); err == nil || e != (coverage.Evidence{}) {
		t.Fatal("replayed coverage evidence emitted")
	}
}

func TestCoverageAgeDeadlineSaturates(t *testing.T) {
	if ageDeadline(9223372036854775806, 60) != 9223372036854775807 {
		t.Fatal("age deadline overflow")
	}
}
