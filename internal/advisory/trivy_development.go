package advisory

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"sort"
	"unicode/utf8"

	"github.com/GoreeCloud/wardveil/internal/core"
)

const (
	maxTrivyReport   = 4 * 1024 * 1024
	maxTrivyResults  = 64
	maxTrivyFindings = 4096
)

var trivyCVE = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,12}$`)
var trivyNSWG = regexp.MustCompile(`^NSWG-ECO-[0-9]{1,12}$`)
var trivyDigest = regexp.MustCompile(`^[a-f0-9]{64}$`)

// DevelopmentVulnerabilitySummary is untrusted advisory evidence, not an
// authenticated Event or a scan authorization. Occurrences count reported rows.
type DevelopmentVulnerabilitySummary struct {
	SchemaVersion int                  `json:"schema_version"`
	Provider      string               `json:"provider"`
	Scope         string               `json:"scope"`
	ReportSHA256  string               `json:"report_sha256"`
	SourceSHA256  string               `json:"claimed_source_sha256"`
	Status        string               `json:"status"`
	ResultCount   int                  `json:"result_count"`
	Occurrences   int                  `json:"occurrences"`
	Findings      []DevelopmentFinding `json:"findings"`
}
type DevelopmentFinding struct {
	ID          string `json:"id"`
	Severity    string `json:"severity"`
	Occurrences int    `json:"occurrences"`
}

// SummarizeTrivyNPM handles the narrow Trivy 0.77 schema-2 filesystem/npm
// report shape. The caller must separately establish provenance, freshness,
// execution status and scope. No raw paths, package names or text are retained.
func SummarizeTrivyNPM(raw []byte, sourceSHA256 string) (DevelopmentVulnerabilitySummary, error) {
	return summarizeTrivyNPM(raw, sourceSHA256, developmentReceiptScope)
}

// SummarizeTrivyNPMAdvisories accepts CVE and observed NSWG-ECO IDs only;
// unknown advisory namespaces remain fail-closed.
func SummarizeTrivyNPMAdvisories(raw []byte, sourceSHA256 string) (DevelopmentVulnerabilitySummary, error) {
	return summarizeTrivyNPM(raw, sourceSHA256, developmentAdvisoryScope)
}

// SummarizeTrivyNPMWithCanary accepts Trivy's real clean-target shape, which
// omits the finding list, only when the same report proves that vulnerability
// matching ran by reporting the Wardveil scan canary. See scan_canary.go.
func SummarizeTrivyNPMWithCanary(raw []byte, sourceSHA256 string) (DevelopmentVulnerabilitySummary, error) {
	return summarizeTrivyNPM(raw, sourceSHA256, developmentCanaryScope)
}

func summarizeTrivyNPM(raw []byte, sourceSHA256, scope string) (DevelopmentVulnerabilitySummary, error) {
	var empty DevelopmentVulnerabilitySummary
	reject := errors.New("unsupported or invalid development vulnerability report")
	if len(raw) == 0 || len(raw) > maxTrivyReport || !utf8.Valid(raw) || !trivyDigest.MatchString(sourceSHA256) || core.HasAmbiguousFlatJSONKeys(raw) {
		return empty, reject
	}
	var report struct {
		SchemaVersion int               `json:"SchemaVersion"`
		ArtifactType  string            `json:"ArtifactType"`
		Results       []json.RawMessage `json:"Results"`
	}
	if err := json.Unmarshal(raw, &report); err != nil || report.SchemaVersion != 2 || report.ArtifactType != "filesystem" || len(report.Results) == 0 || len(report.Results) > maxTrivyResults {
		return empty, reject
	}
	type key struct{ id, severity string }
	counts := make(map[key]int)
	total := 0
	canaries := 0
	for _, item := range report.Results {
		if core.HasAmbiguousFlatJSONKeys(item) {
			return empty, reject
		}
		if scope == developmentCanaryScope {
			canary, err := checkScanCanary(item)
			if err != nil {
				return empty, reject
			}
			if canary {
				canaries++
				continue
			}
		}
		var result struct {
			Packages        []json.RawMessage `json:"Packages"`
			Class           string            `json:"Class"`
			Type            string            `json:"Type"`
			Vulnerabilities []json.RawMessage `json:"Vulnerabilities"`
		}
		if err := json.Unmarshal(item, &result); err != nil || result.Class != "lang-pkgs" || result.Type != "npm" || (result.Vulnerabilities == nil && (scope != developmentCanaryScope || !omittedFindingList(item) || len(result.Packages) == 0)) || len(result.Vulnerabilities) > maxTrivyFindings-total {
			return empty, reject
		}
		for _, row := range result.Vulnerabilities {
			if core.HasAmbiguousFlatJSONKeys(row) {
				return empty, reject
			}
			var finding struct {
				ID       string `json:"VulnerabilityID"`
				Severity string `json:"Severity"`
			}
			if err := json.Unmarshal(row, &finding); err != nil || !(trivyCVE.MatchString(finding.ID) || (scope != developmentReceiptScope && trivyNSWG.MatchString(finding.ID))) {
				return empty, reject
			}
			switch finding.Severity {
			case "UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL":
			default:
				return empty, reject
			}
			counts[key{finding.ID, finding.Severity}]++
			total++
		}
	}
	// Exactly one canary, plus at least one real target. A report holding
	// only the canary assessed nothing and must not become clean coverage.
	if scope == developmentCanaryScope && (canaries != 1 || len(report.Results) < 2) {
		return empty, reject
	}
	digest := sha256.Sum256(raw)
	out := DevelopmentVulnerabilitySummary{SchemaVersion: 1, Provider: "trivy", Scope: scope, ReportSHA256: hex.EncodeToString(digest[:]), SourceSHA256: sourceSHA256, Status: "reported_findings", ResultCount: len(report.Results) - canaries, Occurrences: total, Findings: make([]DevelopmentFinding, 0, len(counts))}
	if total == 0 {
		out.Status = "no_reported_findings_not_clean_verdict"
	}
	for k, n := range counts {
		out.Findings = append(out.Findings, DevelopmentFinding{ID: k.id, Severity: k.severity, Occurrences: n})
	}
	sort.Slice(out.Findings, func(i, j int) bool {
		a, b := out.Findings[i], out.Findings[j]
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		return a.Severity < b.Severity
	})
	return out, nil
}

// VerifyTrivyNPMReport checks the report bytes against a separately supplied
// digest before normalization. The caller still must authenticate that digest
// and the claimed source, scanner execution and freshness independently.
func VerifyTrivyNPMReport(raw []byte, expectedReportSHA256, sourceSHA256 string) (DevelopmentVulnerabilitySummary, error) {
	return verifyTrivyNPMReport(raw, expectedReportSHA256, sourceSHA256, developmentReceiptScope)
}

func verifyTrivyNPMReport(raw []byte, expectedReportSHA256, sourceSHA256, scope string) (DevelopmentVulnerabilitySummary, error) {
	if len(raw) == 0 || len(raw) > maxTrivyReport || !trivyDigest.MatchString(expectedReportSHA256) {
		return DevelopmentVulnerabilitySummary{}, errors.New("invalid report digest or size")
	}
	digest := sha256.Sum256(raw)
	if hex.EncodeToString(digest[:]) != expectedReportSHA256 {
		return DevelopmentVulnerabilitySummary{}, errors.New("report digest mismatch")
	}
	return summarizeTrivyNPM(raw, sourceSHA256, scope)
}
