package coverage

import (
	"reflect"
	"strings"
	"testing"
)

func TestRecoverSnapshotPreservesHistory(t *testing.T) {
	a := asset("1", "npm-advisory", "compromise")
	old := record(a, "npm-advisory")
	old.ObservedAt = now - 50
	old.Findings = "reported"
	latest := old
	latest.ObservedAt = now - 10
	latest.EvidenceSHA256 = strings.Repeat("d", 64)
	s, err := RecoverSnapshot([]Asset{a}, []Evidence{latest, old}, now)
	if err != nil || len(s.Evidence) != 1 || s.Evidence[0] != latest {
		t.Fatal("wrong latest record")
	}
	reversed, err := RecoverSnapshot([]Asset{a}, []Evidence{old, latest}, now)
	if err != nil || !reflect.DeepEqual(s, reversed) {
		t.Fatal("history order affected result")
	}
	latest.Findings = "none_reported"
	if _, err := RecoverSnapshot([]Asset{a}, []Evidence{old, latest}, now); err == nil {
		t.Fatal("historical finding silently disappeared")
	}
	latest.Findings = "reported"
	latest.ObservedAt = old.ObservedAt
	if _, err := RecoverSnapshot([]Asset{a}, []Evidence{old, latest}, now); err == nil {
		t.Fatal("ambiguous timestamp accepted")
	}
	if _, err := RecoverSnapshot([]Asset{a}, []Evidence{old, old}, now); err == nil {
		t.Fatal("duplicate record accepted")
	}
	if _, err := RecoverSnapshot([]Asset{a}, nil, now); err == nil {
		t.Fatal("unavailable history treated as empty")
	}
	if s, err := RecoverSnapshot([]Asset{a}, []Evidence{}, now); err != nil || len(s.Evidence) != 0 {
		t.Fatal("explicit empty history rejected")
	}
	old.Scope = "integrity"
	if _, err := RecoverSnapshot([]Asset{a}, []Evidence{old}, now); err == nil {
		t.Fatal("history outside enrolled policy silently dropped")
	}
}
