package isolation

import (
	"strings"
	"testing"
)

func TestIndependentInstances(t *testing.T) {
	a := Policy{RequiredOrigins: []string{"https://a.example", "https://data-a.example:8443"}}
	b := Policy{RequiredOrigins: []string{"https://b.example"}}
	obsA := []Observation{{"https://A.example:443/"}, {"https://data-a.example:8443"}}
	obsB := []Observation{{"https://b.example"}}
	for _, tc := range []struct {
		p    Policy
		obs  []Observation
		want bool
	}{{a, obsA, true}, {b, obsB, true}, {a, obsB, false}, {b, obsA, false}} {
		if got := Evaluate(tc.p, tc.obs, true); got.Accepted != tc.want {
			t.Fatalf("unexpected result: %+v", got)
		}
	}
}

func TestIncompleteAndUnexpectedEvidence(t *testing.T) {
	p := Policy{RequiredOrigins: []string{"https://a.example", "https://data.example"}}
	cases := []struct {
		obs      []Observation
		complete bool
		reason   string
	}{
		{nil, true, "incomplete_observation"},
		{[]Observation{{"https://a.example"}}, true, "required_destination_missing"},
		{[]Observation{{"https://a.example"}, {"https://data.example"}}, false, "incomplete_observation"},
		{[]Observation{{"https://a.example"}, {"https://owner.example"}}, true, "unexpected_destination"},
		{[]Observation{{"https://a.example:8443"}}, true, "unexpected_destination"},
		{[]Observation{{"https://a.example/path"}}, true, "invalid_observation"},
		{make([]Observation, MaxObservations+1), true, "incomplete_observation"},
	}
	for _, tc := range cases {
		got := Evaluate(p, tc.obs, tc.complete)
		if got.Accepted || got.Reason != tc.reason || got.Count != 0 {
			t.Fatalf("unexpected result: %+v", got)
		}
	}
}

func TestUnsafeAndAmbiguousOrigins(t *testing.T) {
	for _, raw := range []string{
		"", "http://a.example", "https://user:synthetic@a.example",
		"https://a.example?q=secret", "https://a.example?", "https://a.example#",
		"https://a.example/path", "https://a.example/%2f", "https://a.example:0",
		"https://a.example:65536", "https://a.example:", "https://a.example:0443",
		"https://a.example.", "https://a..example", "https://127.1",
		"https://0x7f000001", "https://[::1]", "https://a.example\n", strings.Repeat("a", 301),
	} {
		got := Evaluate(Policy{RequiredOrigins: []string{raw}}, []Observation{{"https://a.example"}}, true)
		if got.Accepted || got.Reason != "invalid_policy" {
			t.Fatalf("invalid policy accepted: %+v", got)
		}
	}
	got := Evaluate(Policy{RequiredOrigins: []string{"https://a.example", "https://A.example:443/"}}, []Observation{{"https://a.example"}}, true)
	if got.Accepted || got.Reason != "duplicate_policy_origin" {
		t.Fatalf("duplicate accepted: %+v", got)
	}
}

func TestBoundsAndRedaction(t *testing.T) {
	for _, p := range []Policy{{}, {RequiredOrigins: make([]string, MaxOrigins+1)}} {
		if Evaluate(p, nil, true).Accepted {
			t.Fatal("invalid policy accepted")
		}
	}
	p := Policy{RequiredOrigins: []string{"https://a.example"}}
	got := Evaluate(p, []Observation{{"https://private-fixture.example"}}, true)
	if got != (Result{Reason: "unexpected_destination"}) {
		t.Fatalf("unexpected result: %+v", got)
	}
	ok := Evaluate(p, []Observation{{"https://a.example"}, {"https://a.example"}}, true)
	if ok != (Result{Accepted: true, Reason: "supplied_observations_match", Count: 2}) {
		t.Fatalf("unexpected result: %+v", ok)
	}
}
