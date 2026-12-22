package advisory

import (
	"encoding/json"
	"errors"
	"strings"

	"github.com/GoreeCloud/wardveil/internal/core"
)

// The scan canary is a positive control for "nothing was reported".
//
// Trivy omits the Vulnerabilities field for a target with no findings. It
// emits the same shape when vulnerability scanning was not enabled at all, for
// example with only the license or secret scanner selected. A missing list is
// therefore ambiguous, and reading it as clean would certify an unscanned,
// vulnerable project.
//
// The collector places a lockfile naming one package with a long-published
// advisory at scanCanaryTarget inside the captured tree, never in the product
// source. One report comes from one scanner run, so a reported canary shows
// that matching ran and the database could match for that run. It does not
// show that every lockfile was discovered or that the database is complete.
const (
	scanCanaryTarget   = "wardveil-scan-canary/package-lock.json"
	scanCanaryPackage  = "minimist"
	scanCanaryVersion  = "0.0.8"
	scanCanaryAdvisory = "CVE-2021-44906"
)

// checkScanCanary reports whether item is the canary target. A canary that is
// present but silent, altered or malformed is an error, never a plain target.
func checkScanCanary(item json.RawMessage) (bool, error) {
	reject := errors.New("scan canary rejected")
	var result struct {
		Target          string            `json:"Target"`
		Class           string            `json:"Class"`
		Type            string            `json:"Type"`
		Vulnerabilities []json.RawMessage `json:"Vulnerabilities"`
	}
	if json.Unmarshal(item, &result) != nil {
		return false, reject
	}
	if result.Target != scanCanaryTarget {
		return false, nil
	}
	if result.Class != "lang-pkgs" || result.Type != "npm" || len(result.Vulnerabilities) == 0 || len(result.Vulnerabilities) > maxTrivyFindings {
		return true, reject
	}
	detected := false
	for _, row := range result.Vulnerabilities {
		if core.HasAmbiguousFlatJSONKeys(row) {
			return true, reject
		}
		var f struct{ VulnerabilityID, PkgID, PkgName, InstalledVersion string }
		if json.Unmarshal(row, &f) != nil || f.PkgName != scanCanaryPackage || f.InstalledVersion != scanCanaryVersion || f.PkgID != scanCanaryPackage+"@"+scanCanaryVersion {
			return true, reject
		}
		detected = detected || f.VulnerabilityID == scanCanaryAdvisory
	}
	if !detected {
		return true, reject
	}
	return true, nil
}

// omittedFindingList distinguishes Trivy's omitted field from an explicit
// null or an alias, which the scanner does not emit and stay rejected.
func omittedFindingList(item json.RawMessage) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(item, &fields) != nil {
		return false
	}
	for name := range fields {
		if strings.EqualFold(name, "Vulnerabilities") {
			return false
		}
	}
	return true
}
