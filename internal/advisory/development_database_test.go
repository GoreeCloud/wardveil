package advisory

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"
)

func databaseFixture(t *testing.T, now time.Time) ([]byte, []byte, DevelopmentDatabasePins) {
	t.Helper()
	db := []byte("synthetic database snapshot")
	m, err := json.Marshal(map[string]any{"Version": 2, "UpdatedAt": now.Add(-300 * time.Second), "DownloadedAt": now.Add(-200 * time.Second), "NextUpdate": now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	return m, db, DevelopmentDatabasePins{fmt.Sprintf("%x", sha256.Sum256(db)), fmt.Sprintf("%x", sha256.Sum256(m)), int64(len(db))}
}

type unreadDatabase struct{ t *testing.T }

func (r unreadDatabase) Read([]byte) (int, error) {
	r.t.Fatal("invalid metadata caused database read")
	return 0, io.EOF
}

func TestDevelopmentDatabaseVerification(t *testing.T) {
	now := time.Unix(1800000000, 0)
	m, db, p := databaseFixture(t, now)
	if _, err := VerifyDevelopmentDatabase(m, bytes.NewReader(db), p, now); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyDevelopmentDatabase(m, unreadDatabase{t}, p, now.Add(time.Hour)); err == nil {
		t.Fatal("overdue metadata accepted")
	}
	for name, raw := range map[string][]byte{
		"duplicate":     append(append([]byte{}, m[:len(m)-1]...), []byte(`,"VERSION":2}`)...),
		"unknown":       append(append([]byte{}, m[:len(m)-1]...), []byte(`,"Other":2}`)...),
		"wrong case":    []byte(strings.Replace(string(m), `"Version"`, `"version"`, 1)),
		"wrong version": []byte(strings.Replace(string(m), `"Version":2`, `"Version":3`, 1)),
		"null updated":  []byte(`{"Version":2,"UpdatedAt":null,"DownloadedAt":null,"NextUpdate":null}`),
		"trailing":      append(append([]byte{}, m...), []byte("{}")...),
		"oversize":      bytes.Repeat([]byte(" "), 4097),
	} {
		t.Run(name, func(t *testing.T) {
			bad := p
			bad.MetadataSHA256 = fmt.Sprintf("%x", sha256.Sum256(raw))
			if _, err := VerifyDevelopmentDatabase(raw, unreadDatabase{t}, bad, now); err == nil {
				t.Fatal("bad metadata accepted")
			}
		})
	}
	for _, raw := range [][]byte{db[:len(db)-1], append(append([]byte{}, db...), 0), bytes.Repeat([]byte("x"), len(db))} {
		if _, err := VerifyDevelopmentDatabase(m, bytes.NewReader(raw), p, now); err == nil {
			t.Fatal("wrong database accepted")
		}
	}
	bad := p
	bad.MetadataSHA256 = strings.Repeat("f", 64)
	if _, err := VerifyDevelopmentDatabase(m, unreadDatabase{t}, bad, now); err == nil {
		t.Fatal("wrong metadata pin accepted")
	}
}

func TestDevelopmentDatabaseAdmission(t *testing.T) {
	raw, r, tr, key := replayFixture(t)
	m, db, p := databaseFixture(t, tr.Now)
	d, err := VerifyDevelopmentDatabase(m, bytes.NewReader(db), p, tr.Now)
	if err != nil {
		t.Fatal(err)
	}
	r.DatabaseSHA256 = p.DatabaseSHA256
	tr.DatabaseSHA256 = p.DatabaseSHA256
	wire, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	sig := replaySign(t, r, key)
	o, err := d.Observation(raw, r.SourceSHA256, r.ScannerSHA256, tr.Now.Add(-30*time.Second), tr.Now.Add(-10*time.Second), tr.Now)
	if err != nil {
		t.Fatal(err)
	}
	_, policy := freshFixture(r)
	g, err := NewDevelopmentReplayGuard(1)
	if err != nil {
		t.Fatal(err)
	}
	bad := o
	bad.DatabaseUpdatedAt++
	if _, err := g.VerifyDatabaseFreshOnceJSON(raw, wire, sig, tr, d, bad, policy); err == nil {
		t.Fatal("unbound metadata time accepted")
	}
	if _, err := g.VerifyDatabaseFreshOnceJSON(raw, wire, sig, tr, VerifiedDevelopmentDatabase{}, o, policy); err == nil {
		t.Fatal("zero witness admitted")
	}
	if _, err := g.VerifyDatabaseFreshOnceJSON(raw, wire, sig, tr, d, o, policy); err != nil {
		t.Fatal(err)
	}
	if _, err := g.VerifyDatabaseFreshOnceJSON(raw, wire, sig, tr, d, o, policy); err == nil {
		t.Fatal("replay admitted")
	}
	late := tr
	late.Now = tr.Now.Add(time.Hour)
	if err := d.validateObservation(late, o); err == nil {
		t.Fatal("database overdue at admission")
	}
}
