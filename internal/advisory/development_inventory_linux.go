//go:build linux

package advisory

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"sort"
	"strings"
	"syscall"

	"github.com/GoreeCloud/wardveil/internal/coverage"
	"github.com/GoreeCloud/wardveil/internal/privatejournal"
)

const maxCoverageRecordBytes = 1024

type persistedCoverage struct {
	Version  int               `json:"version"`
	Evidence coverage.Evidence `json:"evidence"`
}

func decodeCoverageRecord(name string, data []byte) (coverage.Evidence, error) {
	reject := errors.New("invalid coverage journal record")
	var p persistedCoverage
	if len(data) == 0 || len(data) > maxCoverageRecordBytes || json.Unmarshal(data, &p) != nil || p.Version != 1 {
		return coverage.Evidence{}, reject
	}
	// Exact canonical representation rejects duplicate, unknown, alias and
	// noncanonical fields, including truncated and appended records.
	canonical, err := json.Marshal(p)
	e := p.Evidence
	if err != nil || !bytes.Equal(canonical, data) || name != e.EvidenceSHA256+durableReceiptSuffix ||
		e.Scope != "npm-advisory" || e.Outcome != "completed" {
		return coverage.Evidence{}, reject
	}
	a := coverage.Asset{ID: e.AssetID, RevisionSHA256: e.RevisionSHA256, PolicySHA256: e.PolicySHA256, Required: []coverage.Requirement{{Scope: e.Scope, MaxAgeSeconds: 1}}}
	if _, err := coverage.Evaluate(coverage.Snapshot{Version: 1, Assets: []coverage.Asset{a}, Evidence: []coverage.Evidence{e}}, e.ObservedAt); err != nil {
		return coverage.Evidence{}, reject
	}
	return e, nil
}

func (g *DurableDevelopmentReplayGuard) persistCoverage(e coverage.Evidence, durable bool) error {
	name := e.EvidenceSHA256 + durableReceiptSuffix
	if !durable {
		return g.reserve(name, []byte(durableReceiptMarker), markerMode)
	}
	data, err := json.Marshal(persistedCoverage{Version: 1, Evidence: e})
	if err != nil {
		return err
	}
	if _, err := decodeCoverageRecord(name, data); err != nil {
		return err
	}
	return g.reserve(name, data, coverageMode)
}

// ReadCoverageHistory reopens a complete coverage-mode ledger without
// consuming another receipt. An unknown, mixed-mode, unsafe or incomplete
// entry blocks the entire read. This is local recovery, not attestation.
// Caller must independently protect ledger identity, contents and ancestors
// against hostile writers, deletion and rollback across restarts.
func (g *DurableDevelopmentReplayGuard) ReadCoverageHistory() ([]coverage.Evidence, error) {
	reject := errors.New("coverage journal recovery rejected")
	if g == nil || g.identity == nil || g.maxEntries < 1 || g.maxEntries > 4096 {
		return nil, reject
	}
	dir, err := privatejournal.OpenDirectory(g.path)
	if err != nil {
		return nil, reject
	}
	defer dir.Close()
	info, err := dir.Stat()
	if err != nil || !os.SameFile(info, g.identity) {
		return nil, reject
	}
	if err := syscall.Flock(int(dir.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); err != nil {
		return nil, reject
	}
	defer syscall.Flock(int(dir.Fd()), syscall.LOCK_UN)
	if privatejournal.VerifyDirectory(dir, g.path) != nil {
		return nil, reject
	}
	entries, err := dir.ReadDir(g.maxEntries + 1)
	if (err != nil && !errors.Is(err, io.EOF)) || len(entries) > g.maxEntries {
		return nil, reject
	}
	out := make([]coverage.Evidence, 0, len(entries))
	for _, entry := range entries {
		n := entry.Name()
		if !strings.HasSuffix(n, durableReceiptSuffix) || !trivyDigest.MatchString(strings.TrimSuffix(n, durableReceiptSuffix)) || !entry.Type().IsRegular() {
			return nil, reject
		}
		data, err := privatejournal.ReadDurableRecord(dir, g.path, n, maxCoverageRecordBytes)
		if err != nil {
			return nil, reject
		}
		e, err := decodeCoverageRecord(n, data)
		if err != nil {
			return nil, reject
		}
		out = append(out, e)
	}
	if privatejournal.VerifyDirectory(dir, g.path) != nil {
		return nil, reject
	}
	if dir.Sync() != nil || privatejournal.VerifyDirectory(dir, g.path) != nil {
		return nil, reject
	}
	sort.Slice(out, func(i, j int) bool { return out[i].EvidenceSHA256 < out[j].EvidenceSHA256 })
	return out, nil
}
