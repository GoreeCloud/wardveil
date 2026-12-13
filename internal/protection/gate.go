// Package protection previews evidence-policy decisions. It never
// authorizes actions, authenticates callers, or executes enforcement.
package protection

import (
	"errors"
	"slices"

	"github.com/GoreeCloud/wardveil/internal/coverage"
)

// Policy must come from independently authorized configuration, never
// from the proposed action or untrusted inventory. The required checks
// are the complete approved policy for this action, not a subset chosen
// by the requester. The digest is an external binding, not recomputed here.
type Policy struct {
	Action string
	Asset  coverage.Asset
}

type Reason struct {
	Scope string `json:"scope,omitempty"`
	Code  string `json:"code"`
}

type Decision struct {
	Action         string   `json:"action"`
	AssetID        string   `json:"asset_id,omitempty"`
	RevisionSHA256 string   `json:"revision_sha256,omitempty"`
	PolicySHA256   string   `json:"policy_sha256,omitempty"`
	EvaluatedAt    int64    `json:"evaluated_at"`
	Disposition    string   `json:"disposition"`
	Authority      string   `json:"authority"`
	Reasons        []Reason `json:"reasons"`
}

// Evaluate returns an observe-only decision based on the supplied records.
// A nil error never grants permission. Invalid inputs return a hold with
// a sanitized reason and error. All findings in the selected asset's
// supplied records require review, including superseded findings.
func Evaluate(p Policy, snapshot coverage.Snapshot, now int64) (Decision, error) {
	d := Decision{Action: "unknown", EvaluatedAt: now, Disposition: "would_hold", Authority: "preview_only_no_action_authority", Reasons: []Reason{}}
	reject := func(code string) (Decision, error) {
		d.Reasons = append(d.Reasons, Reason{Code: code})
		return d, errors.New("protection policy evaluation rejected")
	}
	switch p.Action {
	case "file-intake", "deployment", "release", "integration-access":
		d.Action = p.Action
	default:
		return reject("unsupported_action")
	}
	// Validate the independently supplied enrollment, including every
	// required scope and age. No empty or malformed policy can pass.
	if _, err := coverage.Evaluate(coverage.Snapshot{Version: 1, Assets: []coverage.Asset{p.Asset}, Evidence: []coverage.Evidence{}}, now); err != nil {
		return reject("invalid_policy")
	}
	d.AssetID, d.RevisionSHA256, d.PolicySHA256 = p.Asset.ID, p.Asset.RevisionSHA256, p.Asset.PolicySHA256
	report, err := coverage.Evaluate(snapshot, now)
	if err != nil {
		return reject("invalid_snapshot")
	}
	var selected *coverage.Asset
	for i := range snapshot.Assets {
		if snapshot.Assets[i].ID == p.Asset.ID {
			selected = &snapshot.Assets[i]
			break
		}
	}
	if selected == nil {
		return reject("asset_not_enrolled")
	}
	if selected.RevisionSHA256 != p.Asset.RevisionSHA256 || selected.PolicySHA256 != p.Asset.PolicySHA256 {
		return reject("revision_or_policy_mismatch")
	}
	// Compare policy contents as well as the supplied digest. Ordering
	// does not change meaning; omissions and age substitutions do.
	expected := slices.Clone(p.Asset.Required)
	actual := slices.Clone(selected.Required)
	less := func(a, b coverage.Requirement) int {
		if a.Scope < b.Scope {
			return -1
		}
		if a.Scope > b.Scope {
			return 1
		}
		return 0
	}
	slices.SortFunc(expected, less)
	slices.SortFunc(actual, less)
	if !slices.Equal(expected, actual) {
		return reject("required_checks_mismatch")
	}
	for _, a := range report.Assets {
		if a.ID != p.Asset.ID {
			continue
		}
		for _, c := range a.Checks {
			if c.State != "current" {
				d.Reasons = append(d.Reasons, Reason{c.Scope, c.State + "_evidence"})
			} else if c.Outcome != "completed" {
				d.Reasons = append(d.Reasons, Reason{c.Scope, "assessment_" + c.Outcome})
			}
			if c.Findings == "reported" {
				d.Reasons = append(d.Reasons, Reason{c.Scope, "reported_findings_require_review"})
			}
		}
	}
	if len(d.Reasons) == 0 {
		d.Disposition = "no_configured_evidence_blockers"
	}
	return d, nil
}

// EvaluateHistory is the conservative preview for a complete, independently
// trusted journal history. Projection failure is a hold, never a fallback
// to the latest records or an empty inventory. Retest candidates do not
// alter this decision.
func EvaluateHistory(p Policy, assets []coverage.Asset, history []coverage.Evidence, now int64) (Decision, error) {
	s, err := coverage.RecoverSnapshot(assets, history, now)
	if err != nil {
		return Decision{Action: "unknown", EvaluatedAt: now, Disposition: "would_hold", Authority: "preview_only_no_action_authority", Reasons: []Reason{{Code: "history_review_required"}}}, errors.New("protection history evaluation rejected")
	}
	return Evaluate(p, s, now)
}
