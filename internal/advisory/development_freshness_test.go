package advisory

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"
)

func freshFixture(r DevelopmentReceipt) (DevelopmentFreshnessObservation, DevelopmentFreshnessPolicy) {
	return DevelopmentFreshnessObservation{
		ReportSHA256: r.ReportSHA256, SourceSHA256: r.SourceSHA256,
		ScannerSHA256: r.ScannerSHA256, DatabaseSHA256: r.DatabaseSHA256,
		DatabaseUpdatedAt: r.IssuedAt - 300, ScanStartedAt: r.IssuedAt - 30,
		ScanCompletedAt: r.IssuedAt - 10, ObservedAt: r.IssuedAt,
	}, DevelopmentFreshnessPolicy{MaxScanAgeSeconds: 10, MaxDatabaseAgeSeconds: 300}
}

func TestDevelopmentFreshnessAdmission(t *testing.T) {
	raw, r, tr, key := replayFixture(t)
	wire, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	sig := replaySign(t, r, key)
	o, p := freshFixture(r)
	g, err := NewDevelopmentReplayGuard(1)
	if err != nil {
		t.Fatal(err)
	}
	type scenario struct {
		o  DevelopmentFreshnessObservation
		p  DevelopmentFreshnessPolicy
		tr DevelopmentTrust
	}
	cases := map[string]func(*scenario){
		"missing observation":           func(s *scenario) { s.o = DevelopmentFreshnessObservation{} },
		"missing policy":                func(s *scenario) { s.p = DevelopmentFreshnessPolicy{} },
		"unbounded scan age":            func(s *scenario) { s.p.MaxScanAgeSeconds = 86401 },
		"unbounded database age":        func(s *scenario) { s.p.MaxDatabaseAgeSeconds = 604801 },
		"negative age":                  func(s *scenario) { s.p.MaxScanAgeSeconds = -1 },
		"stale scan":                    func(s *scenario) { s.o.ScanCompletedAt-- },
		"stale database":                func(s *scenario) { s.o.DatabaseUpdatedAt-- },
		"wrong report":                  func(s *scenario) { s.o.ReportSHA256 = strings.Repeat("f", 64) },
		"wrong source":                  func(s *scenario) { s.o.SourceSHA256 = strings.Repeat("f", 64) },
		"wrong scanner":                 func(s *scenario) { s.o.ScannerSHA256 = strings.Repeat("f", 64) },
		"wrong database":                func(s *scenario) { s.o.DatabaseSHA256 = strings.Repeat("f", 64) },
		"database after start":          func(s *scenario) { s.o.DatabaseUpdatedAt = s.o.ScanStartedAt + 1 },
		"scan reversed":                 func(s *scenario) { s.o.ScanStartedAt = s.o.ScanCompletedAt + 1 },
		"scan after issue":              func(s *scenario) { s.o.ScanCompletedAt = r.IssuedAt + 1 },
		"observation before completion": func(s *scenario) { s.o.ObservedAt = s.o.ScanCompletedAt - 1 },
		"future observation":            func(s *scenario) { s.o.ObservedAt = r.IssuedAt + 1 },
		"missing clock":                 func(s *scenario) { s.tr.Now = time.Time{} },
		"expired":                       func(s *scenario) { s.tr.Now = time.Unix(r.ExpiresAt, 0) },
		"extreme negative time":         func(s *scenario) { s.o.DatabaseUpdatedAt = math.MinInt64 },
		"extreme future time":           func(s *scenario) { s.o.ObservedAt = math.MaxInt64 },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			s := scenario{o, p, tr}
			change(&s)
			if out, err := g.VerifyFreshOnceJSON(raw, wire, sig, s.tr, s.o, s.p); err == nil || out.Status != "" {
				t.Fatal("invalid freshness admitted")
			}
		})
	}
	bad := append([]byte{}, sig...)
	bad[0] ^= 1
	if _, err := g.VerifyFreshOnceJSON(raw, wire, bad, tr, o, p); err == nil {
		t.Fatal("bad signature admitted")
	}
	if out, err := g.VerifyFreshOnceJSON(raw, wire, sig, tr, o, p); err != nil || out.Status != "no_reported_findings_not_clean_verdict" {
		t.Fatal("fresh signed evidence rejected or capacity consumed")
	}
	if _, err := g.VerifyFreshOnceJSON(raw, wire, sig, tr, o, p); err == nil {
		t.Fatal("replay accepted")
	}
}
