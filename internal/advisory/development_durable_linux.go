//go:build linux

package advisory

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"strings"
	"syscall"

	"github.com/GoreeCloud/wardveil/internal/privatejournal"
)

type journalMode int

const (
	markerMode journalMode = iota
	coverageMode
	findingMode
)

const durableReceiptSuffix = ".consumed"
const durableReceiptMarker = "wardveil-development-receipt-consumed-v1\n"

// DurableDevelopmentReplayGuard uses one pre-provisioned private directory
// on a qualified local Linux filesystem per trust boundary. All participating
// processes must use the same directory and configured capacity. No pruning,
// automatic recovery, or recreation is permitted. A full ledger fails closed.
// The operator must protect the directory and its ancestors against deletion,
// replacement, rollback and other writers. This is not a distributed ledger.
type DurableDevelopmentReplayGuard struct {
	path       string
	identity   os.FileInfo
	maxEntries int
}

// OpenDurableDevelopmentReplayGuard never creates or resets a ledger.
func OpenDurableDevelopmentReplayGuard(path string, maxEntries int) (*DurableDevelopmentReplayGuard, error) {
	if maxEntries < 1 || maxEntries > 4096 {
		return nil, errors.New("invalid durable receipt capacity")
	}
	dir, err := privatejournal.OpenDirectory(path)
	if err != nil {
		return nil, errors.New("durable receipt directory unavailable")
	}
	defer dir.Close()
	info, err := dir.Stat()
	if err != nil || privatejournal.VerifyDirectory(dir, path) != nil {
		return nil, errors.New("durable receipt directory unsafe")
	}
	return &DurableDevelopmentReplayGuard{path: path, identity: info, maxEntries: maxEntries}, nil
}

// VerifyOnceJSON verifies the signed claim before reserving a permanent,
// digest-only marker. Return success only after file and directory fsync.
// Uncertain writes, contention and invalid directory state deny admission.
func (g *DurableDevelopmentReplayGuard) VerifyOnceJSON(raw, wire, signature []byte, trust DevelopmentTrust) (DevelopmentVulnerabilitySummary, error) {
	r, err := DecodeDevelopmentReceipt(wire)
	if err != nil {
		return DevelopmentVulnerabilitySummary{}, err
	}
	return g.verifyOnce(raw, r, signature, trust)
}

func (g *DurableDevelopmentReplayGuard) verifyOnce(raw []byte, r DevelopmentReceipt, signature []byte, trust DevelopmentTrust) (DevelopmentVulnerabilitySummary, error) {
	var empty DevelopmentVulnerabilitySummary
	reject := errors.New("durable development receipt admission rejected")
	if g == nil || g.identity == nil || g.maxEntries < 1 || g.maxEntries > 4096 {
		return empty, reject
	}
	out, err := VerifySignedDevelopmentReport(raw, r, signature, trust)
	if err != nil {
		return empty, err
	}
	message, err := r.signingBytes()
	if err != nil {
		return empty, reject
	}
	digest := sha256.Sum256(message)
	name := hex.EncodeToString(digest[:]) + durableReceiptSuffix
	if err := g.reserve(name, []byte(durableReceiptMarker), markerMode); err != nil {
		return empty, reject
	}
	return out, nil
}

func (g *DurableDevelopmentReplayGuard) reserve(name string, content []byte, mode journalMode) error {
	reject := errors.New("durable receipt ledger refused admission")
	if g == nil || g.identity == nil || g.maxEntries < 1 || g.maxEntries > 4096 {
		return reject
	}
	dir, err := privatejournal.OpenDirectory(g.path)
	if err != nil {
		return reject
	}
	defer dir.Close()
	info, err := dir.Stat()
	if err != nil || !os.SameFile(info, g.identity) {
		return reject
	}
	// Linux flock locks the pinned directory inode, serializing capacity
	// accounting across independently opened descriptors and processes.
	// Nonblocking contention intentionally leaves the receipt unadmitted.
	if err := syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return reject
	}
	defer syscall.Flock(int(dir.Fd()), syscall.LOCK_UN)
	if privatejournal.VerifyDirectory(dir, g.path) != nil {
		return reject
	}
	if mode == findingMode && g.maxEntries > maxFindingHistory {
		return reject
	}
	entries, err := dir.ReadDir(g.maxEntries + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return reject
	}
	if len(entries) >= g.maxEntries {
		return reject
	}
	totalGroups := 0
	if mode == findingMode {
		f, err := decodeFindingRecord(name, content)
		if err != nil {
			return reject
		}
		totalGroups = len(f.Findings)
	}
	for _, entry := range entries {
		n := entry.Name()
		if n == name || !strings.HasSuffix(n, durableReceiptSuffix) ||
			!trivyDigest.MatchString(strings.TrimSuffix(n, durableReceiptSuffix)) || !entry.Type().IsRegular() {
			return reject
		}
		limit := int64(maxCoverageRecordBytes)
		if mode == findingMode {
			limit = maxFindingRecordBytes
		}
		data, err := privatejournal.ReadRecord(dir, g.path, n, limit)
		if err != nil {
			return reject
		}
		if mode == findingMode {
			f, err := decodeFindingRecord(n, data)
			if err != nil {
				return reject
			}
			totalGroups += len(f.Findings)
			if totalGroups > maxFindingHistoryGroups {
				return reject
			}
		} else if mode == coverageMode {
			if _, err := decodeCoverageRecord(n, data); err != nil {
				return reject
			}
		} else if string(data) != durableReceiptMarker {
			return reject
		}
	}
	if err := privatejournal.CreateRecord(dir, g.path, name, content); err != nil {
		return reject
	}
	return nil
}
