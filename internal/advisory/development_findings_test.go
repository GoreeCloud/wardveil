package advisory

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/GoreeCloud/wardveil/internal/coverage"
)

func findingFixture(t *testing.T) (FindingAssessment, coverage.Asset) {
	t.Helper()
	_, r, tr, key := replayFixture(t)
	raw := []byte(`{"SchemaVersion":2,"ArtifactType":"filesystem","Results":[{"Class":"lang-pkgs","Type":"npm","Target":"package-lock.json","Vulnerabilities":[{"VulnerabilityID":"CVE-2021-23337","PkgID":"lodash@4.17.15","PkgName":"lodash","InstalledVersion":"4.17.15","Severity":"HIGH"},{"VulnerabilityID":"CVE-2021-23337","PkgID":"lodash@4.17.15","PkgName":"lodash","InstalledVersion":"4.17.15","Severity":"MEDIUM"},{"VulnerabilityID":"CVE-2021-23337","PkgID":"lodash@4.17.14","PkgName":"lodash","InstalledVersion":"4.17.14","Severity":"HIGH"}]}]}`)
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
	a := coverage.Asset{ID: strings.Repeat("1", 32), RevisionSHA256: r.SourceSHA256, PolicySHA256: strings.Repeat("b", 64), Required: []coverage.Requirement{{Scope: "npm-advisory", MaxAgeSeconds: 60}}}
	b := DevelopmentCoverageBinding{AssetID: a.ID, PolicySHA256: a.PolicySHA256}
	out, err := PreviewNPMFindings(raw, wire, sig, tr, d, o, p, a, b)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Findings) != 2 || out.Findings[0].Occurrences+out.Findings[1].Occurrences != 3 {
		t.Fatal("component groups lost")
	}
	changed := append(append([]byte{}, raw...), ' ')
	if _, err := PreviewNPMFindings(changed, wire, sig, tr, d, o, p, a, b); err == nil {
		t.Fatal("tampered report accepted")
	}
	encoded, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "lodash") || strings.Contains(string(encoded), "package-lock.json") {
		t.Fatal("raw component identity disclosed")
	}
	return out, a
}

func TestComponentFindingIdentity(t *testing.T) {
	raw := []byte(`{"Results":[{"Target":"package-lock.json","Vulnerabilities":[{"VulnerabilityID":"CVE-2021-23337","PkgID":"lodash@4.17.15","PkgName":"lodash","InstalledVersion":"4.17.15","Severity":"HIGH"}]}]}`)
	asset := strings.Repeat("1", 32)
	first, err := componentFindings(raw, asset, developmentReceiptScope)
	if err != nil || len(first) != 1 {
		t.Fatal(err)
	}
	for _, c := range []struct {
		old, new string
		same     bool
	}{
		{"HIGH", "LOW", true},
		{"package-lock.json", "sub/package-lock.json", false},
		{"4.17.15", "4.17.14", false},
		{"CVE-2021-23337", "CVE-2021-23338", false},
	} {
		got, err := componentFindings([]byte(strings.ReplaceAll(string(raw), c.old, c.new)), asset, developmentReceiptScope)
		if err != nil || len(got) != 1 || (got[0].ID == first[0].ID) != c.same {
			t.Fatal("wrong identity comparison")
		}
	}
	for _, bad := range []string{
		strings.Replace(string(raw), "package-lock.json", "../package-lock.json", 1),
		strings.Replace(string(raw), "package-lock.json", "/private/package-lock.json", 1),
		strings.Replace(string(raw), "lodash@4.17.15", "other@4.17.15", 1),
		strings.Replace(string(raw), `"PkgName":"lodash"`, `"PkgName":"lodash","pkgname":"other"`, 1),
	} {
		if _, err := componentFindings([]byte(bad), asset, developmentReceiptScope); err == nil {
			t.Fatal("invalid component accepted")
		}
	}
	other, err := componentFindings(raw, strings.Repeat("2", 32), developmentReceiptScope)
	if err != nil || other[0].ID == first[0].ID {
		t.Fatal("asset identity not bound")
	}
}
func TestTrackFindingsNeverClosesOnAbsence(t *testing.T) {
	first, a := findingFixture(t)
	next := first
	next.Evidence.ObservedAt++
	next.Evidence.EvidenceSHA256 = strings.Repeat("d", 64)
	next.ReportSHA256 = strings.Repeat("e", 64)
	next.Findings = append([]ComponentFinding{}, first.Findings[:1]...)
	history := []coverage.Evidence{first.Evidence, next.Evidence}
	now := next.Evidence.ObservedAt
	out, err := TrackNPMFindings(a, history, []FindingAssessment{next, first}, now)
	if err != nil || len(out) != 2 || out[0].Assessments != 2 || out[0].State != "reported_in_latest" || out[1].State != "not_reported_in_latest_review_required" {
		t.Fatalf("wrong history: %+v %v", out, err)
	}
	reversed, err := TrackNPMFindings(a, history, []FindingAssessment{first, next}, now)
	if err != nil || !reflect.DeepEqual(out, reversed) {
		t.Fatal("order changed history")
	}
	if _, err := TrackNPMFindings(a, history, []FindingAssessment{next}, now); err == nil {
		t.Fatal("missing assessment accepted")
	}
	invalid := next
	invalid.Findings = nil
	if _, err := TrackNPMFindings(a, history, []FindingAssessment{first, invalid}, now); err == nil {
		t.Fatal("missing finding detail accepted")
	}
	invalid = next
	invalid.Evidence.PolicySHA256 = strings.Repeat("f", 64)
	if _, err := TrackNPMFindings(a, history, []FindingAssessment{first, invalid}, now); err == nil {
		t.Fatal("policy substitution accepted")
	}
	next.Evidence.Findings = "none_reported"
	next.Findings = []ComponentFinding{}
	history[1] = next.Evidence
	out, err = TrackNPMFindings(a, history, []FindingAssessment{first, next}, now)
	if err != nil || len(out) != 2 || out[0].State != "not_reported_in_latest_review_required" || out[1].State != "not_reported_in_latest_review_required" {
		t.Fatal("no-findings observation erased history")
	}
}
