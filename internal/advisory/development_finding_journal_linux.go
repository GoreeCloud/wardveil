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

const maxFindingRecordBytes = 1024 * 1024

type findingRecord struct {
	Version    int               `json:"version"`
	Assessment FindingAssessment `json:"assessment"`
}

func decodeFindingRecord(name string, data []byte) (FindingAssessment, error) {
	reject := errors.New("invalid finding journal record")
	var record findingRecord
	if len(data) == 0 || len(data) > maxFindingRecordBytes || json.Unmarshal(data, &record) != nil || record.Version != 2 {
		return FindingAssessment{}, reject
	}
	canonical, err := json.Marshal(record)
	f := record.Assessment
	e := f.Evidence
	if err != nil || !bytes.Equal(canonical, data) || name != e.EvidenceSHA256+durableReceiptSuffix || e.Scope != "npm-advisory" || e.Outcome != "completed" {
		return FindingAssessment{}, reject
	}
	a := coverage.Asset{ID: e.AssetID, RevisionSHA256: e.RevisionSHA256, PolicySHA256: e.PolicySHA256, Required: []coverage.Requirement{{Scope: e.Scope, MaxAgeSeconds: 1}}}
	if _, err := TrackNPMFindings(a, []coverage.Evidence{e}, []FindingAssessment{f}, e.ObservedAt); err != nil {
		return FindingAssessment{}, reject
	}
	for i := 1; i < len(f.Findings); i++ {
		if f.Findings[i-1].ID >= f.Findings[i].ID {
			return FindingAssessment{}, reject
		}
	}
	return f, nil
}

// AdmitAndPersistNPMFindings stores validated details, coverage and the
// consumed claim identity together. Dedicated, pre-provisioned ledger
// required; no migration or reset of existing replay history is implied.
func (g *DurableDevelopmentReplayGuard) AdmitAndPersistNPMFindings(raw, wire, sig []byte, tr DevelopmentTrust, d VerifiedDevelopmentDatabase, o DevelopmentFreshnessObservation, p DevelopmentFreshnessPolicy, a coverage.Asset, b DevelopmentCoverageBinding) (FindingAssessment, error) {
	f, err := PreviewNPMFindings(raw, wire, sig, tr, d, o, p, a, b)
	if err != nil {
		return FindingAssessment{}, err
	}
	data, err := json.Marshal(findingRecord{2, f})
	if err != nil {
		return FindingAssessment{}, err
	}
	name := f.Evidence.EvidenceSHA256 + durableReceiptSuffix
	if _, err := decodeFindingRecord(name, data); err != nil {
		return FindingAssessment{}, err
	}
	if err := g.reserve(name, data, findingMode); err != nil {
		return FindingAssessment{}, err
	}
	return f, nil
}

// ReadFindingHistory recovers the complete detail-mode ledger under the
// same descriptor and lock boundary as admission. No partial result is
// returned, and canonical encoding is not authentication of disk content.
func (g *DurableDevelopmentReplayGuard) ReadFindingHistory() ([]FindingAssessment, error) {
	reject := errors.New("finding journal recovery rejected")
	if g == nil || g.identity == nil || g.maxEntries < 1 || g.maxEntries > maxFindingHistory {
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
	if syscall.Flock(int(dir.Fd()), syscall.LOCK_SH|syscall.LOCK_NB) != nil {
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
	out := make([]FindingAssessment, 0, len(entries))
	groups := 0
	for _, entry := range entries {
		n := entry.Name()
		if !strings.HasSuffix(n, durableReceiptSuffix) || !trivyDigest.MatchString(strings.TrimSuffix(n, durableReceiptSuffix)) || !entry.Type().IsRegular() {
			return nil, reject
		}
		data, err := privatejournal.ReadDurableRecord(dir, g.path, n, maxFindingRecordBytes)
		if err != nil {
			return nil, reject
		}
		f, err := decodeFindingRecord(n, data)
		if err != nil {
			return nil, reject
		}
		groups += len(f.Findings)
		if groups > maxFindingHistoryGroups {
			return nil, reject
		}
		out = append(out, f)
	}
	if dir.Sync() != nil || privatejournal.VerifyDirectory(dir, g.path) != nil {
		return nil, reject
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Evidence.EvidenceSHA256 < out[j].Evidence.EvidenceSHA256 })
	return out, nil
}
