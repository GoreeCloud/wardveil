package advisory

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/GoreeCloud/wardveil/internal/core"
	"github.com/GoreeCloud/wardveil/internal/coverage"
)

const maxFindingHistory = 128
const maxFindingHistoryGroups = 16384

var npmName = regexp.MustCompile(`^(@[a-zA-Z0-9._-]+/)?[a-zA-Z0-9._-]+$`)
var packageVersion = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.+_-]*$`)
var targetSegment = regexp.MustCompile(`^[a-zA-Z0-9._@+-]+$`)

// ComponentFinding identifies a reported advisory/component group, not an
// individual dependency graph node. Repeated identical rows are counted.
type ComponentFinding struct {
	ID          string `json:"id"`
	AdvisoryID  string `json:"advisory_id"`
	Severity    string `json:"severity"`
	Occurrences int    `json:"occurrences"`
}

type FindingAssessment struct {
	Evidence     coverage.Evidence  `json:"evidence"`
	ReportSHA256 string             `json:"report_sha256"`
	Findings     []ComponentFinding `json:"findings"`
}

type FindingHistory struct {
	ID                 string `json:"id"`
	AdvisoryID         string `json:"advisory_id"`
	FirstObservedAt    int64  `json:"first_observed_at"`
	LastObservedAt     int64  `json:"last_observed_at"`
	LastEvidenceSHA256 string `json:"last_evidence_sha256"`
	LastSeverity       string `json:"last_severity"`
	Assessments        int    `json:"assessments"`
	State              string `json:"state"`
}

func severityRank(s string) int {
	switch s {
	case "UNKNOWN":
		return 0
	case "LOW":
		return 1
	case "MEDIUM":
		return 2
	case "HIGH":
		return 3
	case "CRITICAL":
		return 4
	}
	return -1
}

func validTarget(s string) bool {
	if len(s) == 0 || len(s) > 512 || path.IsAbs(s) || path.Clean(s) != s {
		return false
	}
	for _, part := range strings.Split(s, "/") {
		if part == "." || part == ".." || !targetSegment.MatchString(part) {
			return false
		}
	}
	return path.Base(s) == "package-lock.json" || path.Base(s) == "npm-shrinkwrap.json"
}

// PreviewNPMFindings validates the same signed fresh receipt as coverage
// admission, then computes bounded component groups. It does not consume
// a receipt or publish evidence. A caller must separately admit the exact
// matching coverage record before treating this as retained evidence.
func PreviewNPMFindings(raw, wire, sig []byte, tr DevelopmentTrust, d VerifiedDevelopmentDatabase, o DevelopmentFreshnessObservation, p DevelopmentFreshnessPolicy, a coverage.Asset, b DevelopmentCoverageBinding) (FindingAssessment, error) {
	e, err := prepareNPMCoverage(raw, wire, sig, tr, d, o, p, a, b)
	if err != nil {
		return FindingAssessment{}, err
	}
	r, err := DecodeDevelopmentReceipt(wire)
	if err != nil {
		return FindingAssessment{}, err
	}
	groups, err := componentFindings(raw, a.ID, r.Scope)
	if err != nil {
		return FindingAssessment{}, err
	}
	if (len(groups) > 0) != (e.Findings == "reported") {
		return FindingAssessment{}, errors.New("finding coverage mismatch")
	}
	return FindingAssessment{e, r.ReportSHA256, groups}, nil
}

// componentFindings runs only after the existing report validator and
// signature checks. The additional narrow shape is intentionally strict.
func componentFindings(raw []byte, assetID, scope string) ([]ComponentFinding, error) {
	reject := errors.New("unsupported component finding identity")
	var report struct{ Results []json.RawMessage }
	if json.Unmarshal(raw, &report) != nil {
		return nil, reject
	}
	groups := map[string]ComponentFinding{}
	targets := map[string]bool{}
	for _, item := range report.Results {
		var result struct {
			Target          string
			Vulnerabilities []json.RawMessage
		}
		if json.Unmarshal(item, &result) != nil || !validTarget(result.Target) || targets[result.Target] {
			return nil, reject
		}
		targets[result.Target] = true
		// The control was verified by the report validator. It is not part of
		// the asset, so it must never be tracked as one of its findings.
		if scope == developmentCanaryScope && result.Target == scanCanaryTarget {
			continue
		}
		for _, row := range result.Vulnerabilities {
			if core.HasAmbiguousFlatJSONKeys(row) {
				return nil, reject
			}
			var f struct{ VulnerabilityID, PkgID, PkgName, InstalledVersion, Severity string }
			if json.Unmarshal(row, &f) != nil || len(f.PkgName) > 214 || !npmName.MatchString(f.PkgName) || len(f.InstalledVersion) > 128 || !packageVersion.MatchString(f.InstalledVersion) || f.PkgID != f.PkgName+"@"+f.InstalledVersion || severityRank(f.Severity) < 0 ||
				!(trivyCVE.MatchString(f.VulnerabilityID) || (scope != developmentReceiptScope && trivyNSWG.MatchString(f.VulnerabilityID))) {
				return nil, reject
			}
			// Canonical tuple for stable grouping within an enrolled asset. This
			// is a plain identifier, not a signature or anonymization mechanism.
			tuple, err := json.Marshal([]string{"wardveil/npm-component-group/v1", assetID, result.Target, f.PkgName, f.InstalledVersion, f.VulnerabilityID})
			if err != nil {
				return nil, reject
			}
			h := sha256.Sum256(tuple)
			id := hex.EncodeToString(h[:])
			g, ok := groups[id]
			if !ok {
				g = ComponentFinding{ID: id, AdvisoryID: f.VulnerabilityID, Severity: f.Severity}
			}
			if severityRank(f.Severity) > severityRank(g.Severity) {
				g.Severity = f.Severity
			}
			g.Occurrences++
			groups[id] = g
		}
	}
	out := make([]ComponentFinding, 0, len(groups))
	for _, g := range groups {
		out = append(out, g)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// TrackNPMFindings correlates independently retained, complete finding
// assessments with the exact matching coverage history for one asset.
// Missing or absent observations never close a finding. The caller must
// authenticate both histories; the digest references alone do not do so.
func TrackNPMFindings(a coverage.Asset, history []coverage.Evidence, assessments []FindingAssessment, now int64) ([]FindingHistory, error) {
	reject := errors.New("finding history rejected")
	if history == nil || assessments == nil || len(history) > coverage.MaxChecks || len(assessments) > maxFindingHistory {
		return nil, reject
	}
	if _, err := coverage.Evaluate(coverage.Snapshot{Version: 1, Assets: []coverage.Asset{a}, Evidence: []coverage.Evidence{}}, now); err != nil {
		return nil, reject
	}
	enrolled := false
	for _, req := range a.Required {
		if req.Scope == "npm-advisory" {
			enrolled = true
		}
	}
	if !enrolled {
		return nil, reject
	}
	records := map[string]coverage.Evidence{}
	allRefs := map[string]bool{}
	times := map[int64]bool{}
	var latest int64
	for _, e := range history {
		if _, err := coverage.Evaluate(coverage.Snapshot{Version: 1, Assets: []coverage.Asset{a}, Evidence: []coverage.Evidence{e}}, now); err != nil {
			return nil, reject
		}
		if allRefs[e.EvidenceSHA256] {
			return nil, reject
		}
		allRefs[e.EvidenceSHA256] = true
		if e.Scope != "npm-advisory" {
			continue
		}
		if _, ok := records[e.EvidenceSHA256]; ok || times[e.ObservedAt] {
			return nil, reject
		}
		if e.Outcome != "completed" {
			return nil, reject
		}
		times[e.ObservedAt] = true
		records[e.EvidenceSHA256] = e
		if e.ObservedAt > latest {
			latest = e.ObservedAt
		}
	}
	if len(records) != len(assessments) {
		return nil, reject
	}
	seen := map[string]bool{}
	tracked := map[string]FindingHistory{}
	total := 0
	for _, assessment := range assessments {
		e := assessment.Evidence
		if expected, ok := records[e.EvidenceSHA256]; !ok || expected != e || seen[e.EvidenceSHA256] || !trivyDigest.MatchString(assessment.ReportSHA256) || assessment.Findings == nil || len(assessment.Findings) > maxTrivyFindings || (len(assessment.Findings) > 0) != (e.Findings == "reported") {
			return nil, reject
		}
		seen[e.EvidenceSHA256] = true
		total += len(assessment.Findings)
		if total > maxFindingHistoryGroups {
			return nil, reject
		}
		ids := map[string]bool{}
		count := 0
		for _, g := range assessment.Findings {
			if !trivyDigest.MatchString(g.ID) || ids[g.ID] || !(trivyCVE.MatchString(g.AdvisoryID) || trivyNSWG.MatchString(g.AdvisoryID)) || severityRank(g.Severity) < 0 || g.Occurrences < 1 || g.Occurrences > maxTrivyFindings-count {
				return nil, reject
			}
			ids[g.ID] = true
			count += g.Occurrences
			f, ok := tracked[g.ID]
			if !ok {
				f = FindingHistory{ID: g.ID, AdvisoryID: g.AdvisoryID, FirstObservedAt: e.ObservedAt}
			}
			if f.AdvisoryID != g.AdvisoryID {
				return nil, reject
			}
			if e.ObservedAt < f.FirstObservedAt {
				f.FirstObservedAt = e.ObservedAt
			}
			if e.ObservedAt > f.LastObservedAt {
				f.LastObservedAt = e.ObservedAt
				f.LastEvidenceSHA256 = e.EvidenceSHA256
				f.LastSeverity = g.Severity
			}
			f.Assessments++
			tracked[g.ID] = f
		}
	}
	out := make([]FindingHistory, 0, len(tracked))
	for _, f := range tracked {
		f.State = "not_reported_in_latest_review_required"
		if f.LastObservedAt == latest {
			f.State = "reported_in_latest"
		}
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}
