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

// FindingReviewJournal is a separate, owner-provisioned local directory.
// Its identity is pinned for this process, not across restarts.
type FindingReviewJournal struct {
	path     string
	identity os.FileInfo
	capacity int
}

func OpenFindingReviewJournal(path string, capacity int) (*FindingReviewJournal, error) {
	if capacity < 1 || capacity > maxReviewRecords {
		return nil, errors.New("invalid review journal capacity")
	}
	dir, err := privatejournal.OpenDirectory(path)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	info, err := dir.Stat()
	if err != nil {
		return nil, err
	}
	return &FindingReviewJournal{path, info, capacity}, nil
}

func (j *FindingReviewJournal) locked(exclusive bool, fn func(*os.File, map[string]StoredFindingReview) error) error {
	reject := errors.New("finding review journal rejected")
	if j == nil || j.identity == nil || j.capacity < 1 || j.capacity > maxReviewRecords {
		return reject
	}
	dir, err := privatejournal.OpenDirectory(j.path)
	if err != nil {
		return reject
	}
	defer dir.Close()
	info, err := dir.Stat()
	if err != nil || !os.SameFile(info, j.identity) {
		return reject
	}
	mode := syscall.LOCK_SH
	if exclusive {
		mode = syscall.LOCK_EX
	}
	if syscall.Flock(int(dir.Fd()), mode|syscall.LOCK_NB) != nil {
		return reject
	}
	defer syscall.Flock(int(dir.Fd()), syscall.LOCK_UN)
	if privatejournal.VerifyDirectory(dir, j.path) != nil {
		return reject
	}
	entries, err := dir.ReadDir(j.capacity + 1)
	if (err != nil && !errors.Is(err, io.EOF)) || len(entries) > j.capacity {
		return reject
	}
	records := make(map[string]StoredFindingReview, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".review") || !trivyDigest.MatchString(strings.TrimSuffix(name, ".review")) || !entry.Type().IsRegular() {
			return reject
		}
		data, err := privatejournal.ReadDurableRecord(dir, j.path, name, maxReviewRecordBytes)
		if err != nil {
			return reject
		}
		r, err := decodeStoredFindingReview(name, data)
		if err != nil {
			return reject
		}
		records[name] = r
	}
	if dir.Sync() != nil || privatejournal.VerifyDirectory(dir, j.path) != nil {
		return reject
	}
	return fn(dir, records)
}

// Append verifies current authority before persisting the signed bytes.
// The digest-addressed record is idempotent only for identical bytes;
// it grants no permission and does not alter finding/coverage journals.
func (j *FindingReviewJournal) Append(raw, sig []byte, tr FindingReviewerTrust, a coverage.Asset, h []coverage.Evidence, details []FindingAssessment, now int64) (string, error) {
	if _, err := VerifyFindingReview(raw, sig, tr, a, h, details, now); err != nil {
		return "", err
	}
	r := StoredFindingReview{1, append([]byte{}, raw...), append([]byte{}, sig...), append([]byte{}, tr.PublicKey...)}
	id, err := r.recordID()
	if err != nil {
		return "", err
	}
	data, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	name := id + ".review"
	err = j.locked(true, func(dir *os.File, records map[string]StoredFindingReview) error {
		if old, ok := records[name]; ok {
			previous, err := json.Marshal(old)
			if err != nil || !bytes.Equal(previous, data) {
				return errors.New("finding review record identity conflict")
			}
			return nil
		}
		if len(records) >= j.capacity {
			return errors.New("finding review journal full")
		}
		return privatejournal.CreateRecord(dir, j.path, name, data)
	})
	if err != nil {
		return "", err
	}
	return id, nil
}

// ReadHistory returns structurally valid, self-signature-checked envelopes.
// Embedded keys are untrusted until independently pinned. This does not
// establish current authorization or historical admission provenance.
func (j *FindingReviewJournal) ReadHistory() ([]StoredFindingReview, error) {
	var out []StoredFindingReview
	err := j.locked(false, func(_ *os.File, records map[string]StoredFindingReview) error {
		names := make([]string, 0, len(records))
		for n := range records {
			names = append(names, n)
		}
		sort.Strings(names)
		out = make([]StoredFindingReview, 0, len(names))
		for _, n := range names {
			out = append(out, records[n])
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
