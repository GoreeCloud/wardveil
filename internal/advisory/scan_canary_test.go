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

const canaryRow = `{"VulnerabilityID":"CVE-2021-44906","PkgID":"minimist@0.0.8","PkgName":"minimist","InstalledVersion":"0.0.8","Severity":"CRITICAL"}`
const canaryResult = `{"Target":"wardveil-scan-canary/package-lock.json","Class":"lang-pkgs","Type":"npm","Packages":[{"ID":"minimist@0.0.8"}],"Vulnerabilities":[` + canaryRow + `]}`

// The shape Trivy 0.77.0 emits for a target without findings, and also for
// any target when vulnerability scanning was not enabled.
const silentResult = `{"Target":"package-lock.json","Class":"lang-pkgs","Type":"npm","Packages":[{"ID":"is-number@7.0.0"}]}`

func canaryReport(results ...string) []byte {
	return []byte(`{"SchemaVersion":2,"ArtifactType":"filesystem","Results":[` + strings.Join(results, ",") + `]}`)
}

func TestScanCanaryMakesSilentTargetMeaningful(t *testing.T) {
	for _, order := range [][]string{{silentResult, canaryResult}, {canaryResult, silentResult}} {
		out, err := SummarizeTrivyNPMWithCanary(canaryReport(order...), reportSource)
		if err != nil || out.Occurrences != 0 || out.ResultCount != 1 || len(out.Findings) != 0 || out.Status != "no_reported_findings_not_clean_verdict" {
			t.Fatalf("proved silent target rejected: %+v %v", out, err)
		}
	}
	// Findings in the product are reported; the control is never counted.
	vulnerable := strings.Replace(silentResult, `]}`, `],"Vulnerabilities":[{"VulnerabilityID":"CVE-2021-23337","Severity":"HIGH"}]}`, 1)
	out, err := SummarizeTrivyNPMWithCanary(canaryReport(vulnerable, canaryResult), reportSource)
	if err != nil || out.Occurrences != 1 || len(out.Findings) != 1 || out.Findings[0].ID != "CVE-2021-23337" {
		t.Fatalf("product finding lost or canary counted: %+v %v", out, err)
	}
}

func TestScanCanaryFailsClosed(t *testing.T) {
	silentCanary := strings.Replace(canaryResult, `,"Vulnerabilities":[`+canaryRow+`]`, "", 1)
	replace := func(old, new string) string {
		out := strings.Replace(canaryResult, old, new, 1)
		if out == canaryResult {
			t.Fatalf("fixture replacement missed %q", old)
		}
		return out
	}
	for name, raw := range map[string][]byte{
		"vulnerability scanner disabled": canaryReport(silentResult, silentCanary),
		"no canary":                      canaryReport(silentResult),
		"canary only":                    canaryReport(canaryResult),
		"two canaries":                   canaryReport(silentResult, canaryResult, canaryResult),
		"empty canary list":              canaryReport(silentResult, replace("["+canaryRow+"]", "[]")),
		"wrong canary advisory":          canaryReport(silentResult, replace("CVE-2021-44906", "CVE-2020-7598")),
		"wrong canary package":           canaryReport(silentResult, replace(`"PkgName":"minimist"`, `"PkgName":"other"`)),
		"wrong canary version":           canaryReport(silentResult, replace(`"InstalledVersion":"0.0.8"`, `"InstalledVersion":"1.2.8"`)),
		"wrong canary ecosystem":         canaryReport(silentResult, replace(`"npm"`, `"pip"`)),
		"canary at other path":           canaryReport(silentResult, replace("wardveil-scan-canary/", "other/")),
		"aliased canary field":           canaryReport(silentResult, replace(`"PkgName":"minimist"`, `"PkgName":"other","pkgname":"minimist"`)),
		"explicit null list":             canaryReport(strings.Replace(silentResult, `]}`, `],"Vulnerabilities":null}`, 1), canaryResult),
		"aliased null list":              canaryReport(strings.Replace(silentResult, `]}`, `],"vulnerabilities":null}`, 1), canaryResult),
		"no analyzed packages":           canaryReport(strings.Replace(silentResult, `[{"ID":"is-number@7.0.0"}]`, `[]`, 1), canaryResult),
	} {
		t.Run(name, func(t *testing.T) {
			if out, err := SummarizeTrivyNPMWithCanary(raw, reportSource); err == nil || out.Status != "" {
				t.Fatalf("unproved report admitted: %+v", out)
			}
		})
	}
	// Earlier scopes keep rejecting the ambiguous shape, canary or not.
	for _, f := range []func([]byte, string) (DevelopmentVulnerabilitySummary, error){SummarizeTrivyNPM, SummarizeTrivyNPMAdvisories} {
		if _, err := f(canaryReport(silentResult, canaryResult), reportSource); err == nil {
			t.Fatal("legacy scope accepted an omitted finding list")
		}
	}
}

// A remediated project must be able to produce signed clean coverage, and the
// signed scope must bind the interpretation.
func TestScanCanarySignedCoverage(t *testing.T) {
	_, r, tr, key := replayFixture(t)
	raw := canaryReport(silentResult, canaryResult)
	metadata, db, pins := databaseFixture(t, tr.Now)
	d, err := VerifyDevelopmentDatabase(metadata, bytes.NewReader(db), pins, tr.Now)
	if err != nil {
		t.Fatal(err)
	}
	r.ReportSHA256 = fmt.Sprintf("%x", sha256.Sum256(raw))
	r.DatabaseSHA256, tr.DatabaseSHA256 = pins.DatabaseSHA256, pins.DatabaseSHA256
	o, err := d.Observation(raw, r.SourceSHA256, r.ScannerSHA256, tr.Now.Add(-30*time.Second), tr.Now.Add(-10*time.Second), tr.Now)
	if err != nil {
		t.Fatal(err)
	}
	p := DevelopmentFreshnessPolicy{MaxScanAgeSeconds: 30, MaxDatabaseAgeSeconds: 600}
	a := coverage.Asset{ID: strings.Repeat("1", 32), RevisionSHA256: r.SourceSHA256, PolicySHA256: strings.Repeat("b", 64), Required: []coverage.Requirement{{Scope: "npm-advisory", MaxAgeSeconds: 60}}}
	b := DevelopmentCoverageBinding{AssetID: a.ID, PolicySHA256: a.PolicySHA256}
	preview := func(scope string) (FindingAssessment, []byte, []byte, error) {
		r.Scope = scope
		wire, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		sig := replaySign(t, r, key)
		out, err := PreviewNPMFindings(raw, wire, sig, tr, d, o, p, a, b)
		return out, wire, sig, err
	}
	out, wire, sig, err := preview(developmentCanaryScope)
	if err != nil || out.Evidence.Findings != "none_reported" || len(out.Findings) != 0 {
		t.Fatalf("clean canary evidence rejected: %+v %v", out, err)
	}
	if _, _, _, err := preview(developmentAdvisoryScope); err == nil {
		t.Fatal("scope without a canary claim accepted silent evidence")
	}
	relabeled := bytes.Replace(wire, []byte(developmentCanaryScope), []byte(developmentAdvisoryScope), 1)
	if _, err := PreviewNPMFindings(raw, relabeled, sig, tr, d, o, p, a, b); err == nil {
		t.Fatal("relabeled scope accepted")
	}
}

// Reports captured from Trivy 0.77.0 on synthetic lockfiles, reduced to the
// fields this parser may read. GC_TRIVY_CANARY_REPORTS selects full captures.
func TestScanCanaryCapturedReports(t *testing.T) {
	dir := os.Getenv("GC_TRIVY_CANARY_REPORTS")
	if dir == "" {
		dir = "testdata/scan-canary"
	}
	for name, want := range map[string]struct {
		ok          bool
		occurrences int
	}{"clean": {true, 0}, "vulnerable": {true, 6}, "vulnerable-license-only": {false, 0}, "clean-without-canary": {false, 0}} {
		raw, err := os.ReadFile(filepath.Join(dir, name+".json"))
		if err != nil {
			t.Fatal(err)
		}
		out, err := SummarizeTrivyNPMWithCanary(raw, reportSource)
		if (err == nil) != want.ok || out.Occurrences != want.occurrences {
			t.Errorf("%s: %+v %v", name, out, err)
		}
		if groups, err := componentFindings(raw, strings.Repeat("1", 32), developmentCanaryScope); want.ok && (err != nil || len(groups) != want.occurrences) {
			t.Errorf("%s: canary entered product findings: %d %v", name, len(groups), err)
		}
	}
}
