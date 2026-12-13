package advisory

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestDevelopmentReceiptWireAdmission(t *testing.T) {
	raw, r, trust, key := replayFixture(t)
	wire, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	sig := replaySign(t, r, key)
	guard, err := NewDevelopmentReplayGuard(1)
	if err != nil {
		t.Fatal(err)
	}
	if decoded, err := DecodeDevelopmentReceipt(wire); err != nil || decoded != r {
		t.Fatal("valid wire receipt rejected")
	}
	s := string(wire)
	cases := map[string][]byte{
		"empty":                   nil,
		"oversized":               []byte(strings.Repeat(" ", maxDevelopmentReceiptBytes+1)),
		"trailing":                []byte(s + "{}"),
		"array":                   []byte("[]"),
		"null":                    []byte("null"),
		"duplicate":               []byte(strings.Replace(s, `"version":1`, `"version":1,"version":1`, 1)),
		"case alias duplicate":    []byte(strings.Replace(s, `"version":1`, `"version":1,"VERSION":1`, 1)),
		"escaped alias duplicate": []byte(strings.Replace(s, `"version":1`, `"version":1,"\u0076ersion":1`, 1)),
		"case alias":              []byte(strings.Replace(s, `"version"`, `"Version"`, 1)),
		"unknown":                 []byte(strings.Replace(s, `"version"`, `"unrecognized"`, 1)),
		"extra":                   []byte(s[:len(s)-1] + `,"extra":1}`),
		"missing":                 []byte(strings.Replace(s, `"version":1,`, "", 1)),
		"null version":            []byte(strings.Replace(s, `"version":1`, `"version":null`, 1)),
		"string version":          []byte(strings.Replace(s, `"version":1`, `"version":"1"`, 1)),
		"float version":           []byte(strings.Replace(s, `"version":1`, `"version":1.0`, 1)),
		"unsupported version":     []byte(strings.Replace(s, `"version":1`, `"version":2`, 1)),
		"invalid scope":           []byte(strings.Replace(s, developmentReceiptScope, "other", 1)),
		"invalid UTF-8":           append(append([]byte{}, wire...), 0xff),
	}
	for name, bad := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := DecodeDevelopmentReceipt(bad); err == nil {
				t.Fatal("bad wire decoded")
			}
			if out, err := guard.VerifyOnceJSON(raw, bad, sig, trust); err == nil || out.Status != "" {
				t.Fatal("bad wire admitted")
			}
		})
	}
	// A structurally valid receipt with an invalid signature must not
	// consume capacity either.
	badSig := append([]byte{}, sig...)
	badSig[0] ^= 1
	if _, err := guard.VerifyOnceJSON(raw, wire, badSig, trust); err == nil {
		t.Fatal("invalid signature admitted")
	}
	if out, err := guard.VerifyOnceJSON(raw, wire, sig, trust); err != nil ||
		out.Status != "no_reported_findings_not_clean_verdict" {
		t.Fatal("valid signed receipt rejected after invalid attempts")
	}
	// Whitespace and field-order changes cannot bypass claim-level replay.
	if _, err := guard.VerifyOnceJSON(raw, append([]byte(" \n"), wire...), sig, trust); err == nil {
		t.Fatal("wire spelling bypassed replay guard")
	}
}
