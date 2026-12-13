// Package coverage evaluates an authorized assessment inventory snapshot.
// It does not discover assets, authenticate evidence, or authorize actions.
package coverage

import (
	"errors"
	"regexp"
	"sort"
)

const MaxAssets = 1024
const MaxChecks = 8192
const MaxAgeSeconds = 90 * 86400

var digest = regexp.MustCompile(`^[a-f0-9]{64}$`)
var assetID = regexp.MustCompile(`^[a-f0-9]{32}$`)

// Scope names are intentionally distinct; a narrow npm advisory assessment
// cannot satisfy a broad dependency-vulnerability requirement.
func validScope(s string) bool {
	switch s {
	case "malware", "npm-advisory", "dependency-vulnerability", "configuration", "compromise", "integrity", "exposure", "recovery":
		return true
	}
	return false
}

type Requirement struct {
	Scope         string `json:"scope"`
	MaxAgeSeconds int64  `json:"max_age_seconds"`
}

type Asset struct {
	ID             string        `json:"id"`
	RevisionSHA256 string        `json:"revision_sha256"`
	PolicySHA256   string        `json:"policy_sha256"`
	Required       []Requirement `json:"required"`
}

// Evidence is a selected latest assessment record supplied by an authorized
// collector. These fields are claims, not an authentication mechanism.
type Evidence struct {
	AssetID        string `json:"asset_id"`
	Scope          string `json:"scope"`
	RevisionSHA256 string `json:"revision_sha256"`
	PolicySHA256   string `json:"policy_sha256"`
	EvidenceSHA256 string `json:"evidence_sha256"`
	ObservedAt     int64  `json:"observed_at"`
	ValidUntil     int64  `json:"valid_until"`
	Outcome        string `json:"outcome"`
	Findings       string `json:"findings"`
}

type Snapshot struct {
	Version  int        `json:"version"`
	Assets   []Asset    `json:"assets"`
	Evidence []Evidence `json:"evidence"`
}

type CheckStatus struct {
	Scope                  string `json:"scope"`
	State                  string `json:"state"`
	Outcome                string `json:"outcome"`
	Findings               string `json:"findings"`
	EvidenceSHA256         string `json:"evidence_sha256,omitempty"`
	EvidenceRevisionSHA256 string `json:"evidence_revision_sha256,omitempty"`
	EvidencePolicySHA256   string `json:"evidence_policy_sha256,omitempty"`
	ObservedAt             int64  `json:"observed_at,omitempty"`
	ValidUntil             int64  `json:"valid_until,omitempty"`
}

type AssetStatus struct {
	ID               string        `json:"id"`
	RevisionSHA256   string        `json:"revision_sha256"`
	PolicySHA256     string        `json:"policy_sha256"`
	State            string        `json:"state"`
	ReportedFindings bool          `json:"reported_findings"`
	Checks           []CheckStatus `json:"checks"`
}

type Counts struct {
	Unknown              int `json:"unknown"`
	Partial              int `json:"partial"`
	Overdue              int `json:"overdue"`
	Failing              int `json:"failing"`
	Assessed             int `json:"assessed"`
	WithReportedFindings int `json:"with_reported_findings"`
}

type Report struct {
	Version     int           `json:"version"`
	EvaluatedAt int64         `json:"evaluated_at"`
	Authority   string        `json:"authority"`
	Counts      Counts        `json:"counts"`
	Assets      []AssetStatus `json:"assets"`
}

type key struct{ id, scope string }

// Evaluate refuses ambiguous, incomplete policy or out-of-scope inputs
// atomically. "assessed" means the configured checks have current completed
// records; it never means clean, secure, or eligible for promotion.
func Evaluate(s Snapshot, now int64) (Report, error) {
	reject := errors.New("invalid coverage snapshot")
	if s.Version != 1 || now <= 0 || len(s.Assets) == 0 || len(s.Assets) > MaxAssets || s.Evidence == nil || len(s.Evidence) > MaxChecks {
		return Report{}, reject
	}
	enrolled := make(map[string]Asset, len(s.Assets))
	required := make(map[key]Requirement)
	for _, a := range s.Assets {
		if !assetID.MatchString(a.ID) || !digest.MatchString(a.RevisionSHA256) || !digest.MatchString(a.PolicySHA256) || len(a.Required) == 0 || len(a.Required) > 8 {
			return Report{}, reject
		}
		if _, ok := enrolled[a.ID]; ok {
			return Report{}, reject
		}
		enrolled[a.ID] = a
		for _, r := range a.Required {
			k := key{a.ID, r.Scope}
			if _, ok := required[k]; ok || !validScope(r.Scope) || r.MaxAgeSeconds < 1 || r.MaxAgeSeconds > MaxAgeSeconds {
				return Report{}, reject
			}
			required[k] = r
		}
	}
	records := make(map[key]Evidence, len(s.Evidence))
	for _, e := range s.Evidence {
		k := key{e.AssetID, e.Scope}
		if _, ok := required[k]; !ok {
			return Report{}, reject
		}
		if _, ok := records[k]; ok {
			return Report{}, reject
		}
		if !digest.MatchString(e.RevisionSHA256) || !digest.MatchString(e.PolicySHA256) || !digest.MatchString(e.EvidenceSHA256) ||
			e.ObservedAt <= 0 || e.ObservedAt > now || e.ValidUntil <= e.ObservedAt {
			return Report{}, reject
		}
		if e.Outcome != "completed" && e.Outcome != "failed" && e.Outcome != "inconclusive" {
			return Report{}, reject
		}
		if e.Findings != "reported" && e.Findings != "none_reported" && e.Findings != "unknown" {
			return Report{}, reject
		}
		if e.Outcome != "completed" && e.Findings == "none_reported" {
			return Report{}, reject
		}
		if e.Outcome == "completed" && e.Findings == "unknown" {
			return Report{}, reject
		}
		records[k] = e
	}
	out := Report{Version: 1, EvaluatedAt: now, Authority: "supplied_records_only_no_security_verdict", Assets: make([]AssetStatus, 0, len(s.Assets))}
	for _, a := range s.Assets {
		as := AssetStatus{ID: a.ID, RevisionSHA256: a.RevisionSHA256, PolicySHA256: a.PolicySHA256, Checks: make([]CheckStatus, 0, len(a.Required))}
		missing, complete, overdue, failing := 0, 0, false, false
		for _, r := range a.Required {
			cs := CheckStatus{Scope: r.Scope, State: "missing", Outcome: "unknown", Findings: "unknown"}
			if e, ok := records[key{a.ID, r.Scope}]; ok {
				cs.Outcome, cs.Findings, cs.EvidenceSHA256, cs.ObservedAt, cs.ValidUntil = e.Outcome, e.Findings, e.EvidenceSHA256, e.ObservedAt, e.ValidUntil
				cs.EvidenceRevisionSHA256, cs.EvidencePolicySHA256 = e.RevisionSHA256, e.PolicySHA256
				if e.Findings == "reported" {
					as.ReportedFindings = true
				}
				switch {
				case e.RevisionSHA256 != a.RevisionSHA256 || e.PolicySHA256 != a.PolicySHA256:
					cs.State = "superseded"
				case now >= e.ValidUntil || now-e.ObservedAt > r.MaxAgeSeconds:
					cs.State = "overdue"
					overdue = true
				default:
					cs.State = "current"
					if e.Outcome == "completed" {
						complete++
					} else {
						failing = true
					}
				}
			} else {
				missing++
			}
			as.Checks = append(as.Checks, cs)
		}
		switch {
		case failing:
			as.State = "failing"
			out.Counts.Failing++
		case overdue:
			as.State = "overdue"
			out.Counts.Overdue++
		case missing == len(a.Required):
			as.State = "unknown"
			out.Counts.Unknown++
		case complete == len(a.Required):
			as.State = "assessed"
			out.Counts.Assessed++
		default:
			as.State = "partial"
			out.Counts.Partial++
		}
		if as.ReportedFindings {
			out.Counts.WithReportedFindings++
		}
		sort.Slice(as.Checks, func(i, j int) bool { return as.Checks[i].Scope < as.Checks[j].Scope })
		out.Assets = append(out.Assets, as)
	}
	sort.Slice(out.Assets, func(i, j int) bool { return out.Assets[i].ID < out.Assets[j].ID })
	return out, nil
}
