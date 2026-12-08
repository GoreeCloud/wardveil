package core

import "testing"

func TestFlatEventWireShape(t *testing.T) {
	for _, raw := range [][]byte{
		[]byte(`{"source":"fixture","event_type":"scan"}`),
		[]byte(`{"source":"\u0066ixture","event_type":"scan"}`),
		[]byte(`{"source":"fixture","occurred_at":"2026-12-08T00:00:00Z"}`),
	} {
		if HasAmbiguousFlatJSONKeys(raw) {
			t.Fatal("valid string-only shape rejected")
		}
	}
	for _, raw := range [][]byte{
		[]byte(`{"source":null}`),
		[]byte(`{"source":true}`),
		[]byte(`{"source":1}`),
		[]byte(`{"source":["fixture"]}`),
		[]byte(`{"source":{"nested":"fixture"}}`),
		[]byte(`{"source":"fixture","SOURCE":"other"}`),
		[]byte(`{"source":"fixture","\u0073ource":"other"}`),
		[]byte(`{"source":"fixture"} {}`),
		append([]byte(`{"source":"`), 0xff, '"', '}'),
	} {
		if !HasAmbiguousFlatJSONKeys(raw) {
			t.Fatal("invalid flat shape accepted")
		}
	}
}
