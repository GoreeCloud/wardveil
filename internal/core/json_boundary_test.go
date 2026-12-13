package core

import "testing"

func TestFlatEventWireShape(t *testing.T) {
	for _, raw := range [][]byte{
		[]byte(`{"source":"fixture","event_type":"scan"}`),
		[]byte(`{"source":"\u0066ixture","event_type":"scan"}`),
		[]byte(`{"source":"fixture","occurred_at":"2026-12-08T00:00:00Z"}`),
	} {
		if HasInvalidEventWireShape(raw) {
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
		if !HasInvalidEventWireShape(raw) {
			t.Fatal("invalid flat shape accepted")
		}
	}
}

func TestGenericObjectShapeSeparateFromEvent(t *testing.T) {
	for _, raw := range [][]byte{
		[]byte(`{"SchemaVersion":2,"Results":[{"Type":"npm"}]}`),
		[]byte(`{"x":null,"y":true,"z":{"nested":1}}`),
		[]byte(`{"Vulnerabilities":[]}`),
	} {
		if HasAmbiguousFlatJSONKeys(raw) {
			t.Fatal("valid generic object rejected")
		}
		if !HasInvalidEventWireShape(raw) {
			t.Fatal("non-string event field admitted")
		}
	}
	for _, raw := range [][]byte{
		[]byte(`{"Results":[],"RESULTS":[]}`),
		[]byte(`{"Results":[1,]}`),
		[]byte(`{"Results":[]} {}`),
		append([]byte(`{"x":"`), 0xff, '"', '}'),
	} {
		if !HasAmbiguousFlatJSONKeys(raw) || !HasInvalidEventWireShape(raw) {
			t.Fatal("invalid object admitted")
		}
	}
}
