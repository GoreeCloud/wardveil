package coverage

import (
	"errors"
	"sort"
)

// RecoverSnapshot projects a bounded, complete, independently trusted
// history onto the current authorized inventory. It never authenticates
// records or declares findings resolved. Until a separate finding closure
// lifecycle exists, a reported finding cannot disappear behind a later
// none-reported assessment; such a projection is refused.
func RecoverSnapshot(assets []Asset, history []Evidence, now int64) (Snapshot, error) {
	reject := errors.New("coverage history projection rejected")
	s := Snapshot{Version: 1, Assets: assets, Evidence: []Evidence{}}
	if history == nil || len(history) > MaxChecks {
		return Snapshot{}, reject
	}
	if _, err := Evaluate(s, now); err != nil {
		return Snapshot{}, reject
	}
	enrolled := make(map[string]Asset, len(assets))
	for _, a := range assets {
		enrolled[a.ID] = a
	}
	latest := make(map[key]Evidence)
	reported := make(map[key]bool)
	seen := make(map[string]bool)
	times := make(map[struct {
		k key
		t int64
	}]bool)
	for _, e := range history {
		a, ok := enrolled[e.AssetID]
		if !ok || seen[e.EvidenceSHA256] {
			return Snapshot{}, reject
		}
		seen[e.EvidenceSHA256] = true
		if _, err := Evaluate(Snapshot{Version: 1, Assets: []Asset{a}, Evidence: []Evidence{e}}, now); err != nil {
			return Snapshot{}, reject
		}
		k := key{e.AssetID, e.Scope}
		tk := struct {
			k key
			t int64
		}{k, e.ObservedAt}
		if times[tk] {
			return Snapshot{}, reject
		}
		times[tk] = true
		if e.Findings == "reported" {
			reported[k] = true
		}
		old, exists := latest[k]
		if exists && old.ObservedAt == e.ObservedAt {
			return Snapshot{}, reject
		}
		if !exists || old.ObservedAt < e.ObservedAt {
			latest[k] = e
		}
	}
	for k, e := range latest {
		if reported[k] && e.Findings != "reported" {
			return Snapshot{}, errors.New("historical reported findings require resolution before projection")
		}
		s.Evidence = append(s.Evidence, e)
	}
	// Return deterministic evidence order, independent of map iteration.
	sort.Slice(s.Evidence, func(i, j int) bool {
		a, b := s.Evidence[i], s.Evidence[j]
		if a.AssetID == b.AssetID {
			return a.Scope < b.Scope
		}
		return a.AssetID < b.AssetID
	})
	return s, nil
}
