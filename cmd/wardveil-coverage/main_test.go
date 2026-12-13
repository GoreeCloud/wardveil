package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/GoreeCloud/wardveil/internal/coverage"
)

func TestRunCoverage(t *testing.T) {
	snapshot := coverage.Snapshot{Version: 1, Assets: []coverage.Asset{{ID: strings.Repeat("1", 32), RevisionSHA256: strings.Repeat("a", 64), PolicySHA256: strings.Repeat("b", 64), Required: []coverage.Requirement{{Scope: "compromise", MaxAgeSeconds: 60}}}}, Evidence: []coverage.Evidence{}}
	raw, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	clock := func() int64 { return 1800000000 }
	if err := run(bytes.NewReader(raw), &out, clock); err != nil {
		t.Fatal(err)
	}
	var r coverage.Report
	if err := json.Unmarshal(out.Bytes(), &r); err != nil || r.Counts.Unknown != 1 || r.EvaluatedAt != clock() {
		t.Fatal("wrong command output")
	}
	out.Reset()
	if err := run(strings.NewReader("{}"), &out, clock); err == nil || out.Len() != 0 {
		t.Fatal("invalid input emitted report")
	}
}
