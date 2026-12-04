package advisory

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
)

var reportSource = strings.Repeat("a", 64)

const fixtureReport = `{"SchemaVersion":2,"ArtifactType":"filesystem","ArtifactName":"/private/test","Results":[{"Class":"lang-pkgs","Type":"npm","Target":"secret-file","Vulnerabilities":[{"VulnerabilityID":"CVE-2021-23337","Severity":"HIGH","PkgName":"private-package","Description":"private text"},{"VulnerabilityID":"CVE-2021-23337","Severity":"HIGH"},{"VulnerabilityID":"CVE-2020-28500","Severity":"MEDIUM"}]}]}`

func TestSummarizeTrivyNPM(t *testing.T) {
	raw := []byte(fixtureReport)
	out, err := SummarizeTrivyNPM(raw, reportSource)
	if err != nil || out.Occurrences != 3 || len(out.Findings) != 2 || out.Findings[1].Occurrences != 2 || out.Status != "reported_findings" || out.ReportSHA256 != fmt.Sprintf("%x", sha256.Sum256(raw)) {
		t.Fatalf("unexpected summary: %+v %v", out, err)
	}
	b, _ := json.Marshal(out)
	for _, value := range []string{"private/test", "secret-file", "private-package", "private text"} {
		if strings.Contains(string(b), value) {
			t.Fatal("private field leaked")
		}
	}
}
func TestSummarizeTrivyNPMEmptyIsNotClean(t *testing.T) {
	out, err := SummarizeTrivyNPM([]byte(`{"SchemaVersion":2,"ArtifactType":"filesystem","Results":[{"Class":"lang-pkgs","Type":"npm","Vulnerabilities":[]}]}`), reportSource)
	if err != nil || out.Status != "no_reported_findings_not_clean_verdict" || out.Occurrences != 0 || out.Findings == nil {
		t.Fatal("empty report misclassified")
	}
}
func TestSummarizeTrivyNPMRejectsInvalid(t *testing.T) {
	valid := fixtureReport
	cases := map[string]string{
		"trailing":          valid + "{}",
		"duplicate root":    strings.Replace(valid, `"SchemaVersion":2`, `"SchemaVersion":2,"schemaversion":1`, 1),
		"wrong schema":      strings.Replace(valid, `"SchemaVersion":2`, `"SchemaVersion":1`, 1),
		"wrong artifact":    strings.Replace(valid, "filesystem", "container_image", 1),
		"wrong target":      strings.Replace(valid, `"npm"`, `"pip"`, 1),
		"duplicate result":  strings.Replace(valid, `"Type":"npm"`, `"Type":"npm","type":"pip"`, 1),
		"duplicate finding": strings.Replace(valid, `"Severity":"HIGH"`, `"Severity":"HIGH","severity":"LOW"`, 1),
		"unknown severity":  strings.Replace(valid, "HIGH", "anything", 1),
		"unrecognized id":   strings.Replace(valid, "CVE-2021-23337", "untrusted text", 1),
		"missing results":   `{"SchemaVersion":2,"ArtifactType":"filesystem"}`,
		"missing list":      `{"SchemaVersion":2,"ArtifactType":"filesystem","Results":[{"Class":"lang-pkgs","Type":"npm"}]}`,
		"null list":         `{"SchemaVersion":2,"ArtifactType":"filesystem","Results":[{"Class":"lang-pkgs","Type":"npm","Vulnerabilities":null}]}`,
		"oversize":          strings.Repeat(" ", maxTrivyReport+1),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			out, err := SummarizeTrivyNPM([]byte(raw), reportSource)
			if err == nil || out.Status != "" {
				t.Fatal("invalid report admitted")
			}
		})
	}
	if _, err := SummarizeTrivyNPM([]byte(valid), "not-a-digest"); err == nil {
		t.Fatal("invalid source digest admitted")
	}
}

// Test with an explicitly supplied synthetic scanner report only. Ordinary
// hosted runs use the deterministic fixtures above and do not access a scanner.
func TestSummarizeTrivyNPMOptionalLocalReport(t *testing.T) {
	path := os.Getenv("GC_TRIVY_SYNTHETIC_REPORT")
	if path == "" {
		t.Skip("local synthetic scanner evidence not supplied")
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal("fixture unavailable")
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxTrivyReport {
		t.Fatal("invalid fixture size")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxTrivyReport+1))
	if err != nil || int64(len(raw)) != st.Size() || len(raw) > maxTrivyReport {
		t.Fatal("fixture read failed")
	}
	out, err := SummarizeTrivyNPM(raw, reportSource)
	if err != nil || out.Occurrences < 1 || out.Status != "reported_findings" {
		t.Fatal("actual synthetic report rejected")
	}
	t.Logf("normalized %d reported occurrences into %d CVE/severity groups", out.Occurrences, len(out.Findings))
}
