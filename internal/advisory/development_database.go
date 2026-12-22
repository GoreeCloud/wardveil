package advisory

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"time"
	"unicode/utf8"

	"github.com/GoreeCloud/wardveil/internal/core"
)

const maxDevelopmentDatabaseBytes int64 = 4 * 1024 * 1024 * 1024
const maxDevelopmentDatabaseMetadataBytes = 4096

// DevelopmentDatabasePins must come from an independently authenticated
// distribution/capture record, not the receipt, cache or report itself.
type DevelopmentDatabasePins struct {
	DatabaseSHA256 string
	MetadataSHA256 string
	DatabaseSize   int64
}

// VerifiedDevelopmentDatabase is a bounded digest and metadata check of
// an independently pinned snapshot, not an upstream signature or proof
// that a scanner used these bytes. Its zero value is unusable.
type VerifiedDevelopmentDatabase struct {
	digest       string
	updatedAt    time.Time
	downloadedAt time.Time
	nextUpdate   time.Time
}

// VerifyDevelopmentDatabase requires an authorized, immutable local snapshot
// reader. The caller owns its lifetime and must prevent replacement, blocking
// reads or concurrent mutation. Stale/invalid metadata is rejected before
// reading the potentially large database. No downloads or filesystem access.
func VerifyDevelopmentDatabase(metadata []byte, database io.Reader, pins DevelopmentDatabasePins, now time.Time) (VerifiedDevelopmentDatabase, error) {
	var empty VerifiedDevelopmentDatabase
	reject := errors.New("development database evidence rejected")
	if database == nil || now.IsZero() || pins.DatabaseSize < 1 || pins.DatabaseSize > maxDevelopmentDatabaseBytes ||
		!trivyDigest.MatchString(pins.DatabaseSHA256) || !trivyDigest.MatchString(pins.MetadataSHA256) ||
		len(metadata) == 0 || len(metadata) > maxDevelopmentDatabaseMetadataBytes || !utf8.Valid(metadata) ||
		core.HasAmbiguousFlatJSONKeys(metadata) {
		return empty, reject
	}
	sum := sha256.Sum256(metadata)
	if hex.EncodeToString(sum[:]) != pins.MetadataSHA256 {
		return empty, reject
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(metadata, &fields); err != nil || len(fields) != 4 {
		return empty, reject
	}
	for _, name := range []string{"Version", "UpdatedAt", "DownloadedAt", "NextUpdate"} {
		if _, ok := fields[name]; !ok {
			return empty, reject
		}
	}
	var m struct {
		Version      int
		UpdatedAt    time.Time
		DownloadedAt time.Time
		NextUpdate   time.Time
	}
	if err := json.Unmarshal(metadata, &m); err != nil || m.Version != 2 ||
		m.UpdatedAt.Unix() <= 0 || m.DownloadedAt.Before(m.UpdatedAt) ||
		m.DownloadedAt.After(now) || !m.NextUpdate.After(m.UpdatedAt) ||
		!now.Before(m.NextUpdate) {
		return empty, reject
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(database, pins.DatabaseSize+1))
	if err != nil || n != pins.DatabaseSize || hex.EncodeToString(h.Sum(nil)) != pins.DatabaseSHA256 {
		return empty, reject
	}
	return VerifiedDevelopmentDatabase{pins.DatabaseSHA256, m.UpdatedAt, m.DownloadedAt, m.NextUpdate}, nil
}

// Observation derives the report hash and database update time from the
// verified snapshot, not a submitted receipt. Source/scanner pins and
// capture times must still come from an authorized independent collector.
func (d VerifiedDevelopmentDatabase) Observation(raw []byte, sourceSHA256, scannerSHA256 string, started, completed, observed time.Time) (DevelopmentFreshnessObservation, error) {
	var empty DevelopmentFreshnessObservation
	if !trivyDigest.MatchString(d.digest) || !trivyDigest.MatchString(sourceSHA256) || !trivyDigest.MatchString(scannerSHA256) ||
		len(raw) == 0 || len(raw) > maxTrivyReport || started.Before(d.downloadedAt) ||
		completed.Before(started) || observed.Before(completed) || !observed.Before(d.nextUpdate) {
		return empty, errors.New("development capture observation rejected")
	}
	sum := sha256.Sum256(raw)
	return DevelopmentFreshnessObservation{
		ReportSHA256: hex.EncodeToString(sum[:]), SourceSHA256: sourceSHA256, ScannerSHA256: scannerSHA256,
		DatabaseSHA256: d.digest, DatabaseUpdatedAt: d.updatedAt.Unix(), ScanStartedAt: started.Unix(),
		ScanCompletedAt: completed.Unix(), ObservedAt: observed.Unix(),
	}, nil
}

// VerifyDatabaseFreshOnceJSON additionally enforces the pinned database's
// next-update deadline at admission. The observation must be derived from
// this snapshot; the existing signature and replay checks remain required.
func (g *DevelopmentReplayGuard) VerifyDatabaseFreshOnceJSON(raw, wire, sig []byte, tr DevelopmentTrust, d VerifiedDevelopmentDatabase, o DevelopmentFreshnessObservation, p DevelopmentFreshnessPolicy) (DevelopmentVulnerabilitySummary, error) {
	if err := d.validateObservation(tr, o); err != nil {
		return DevelopmentVulnerabilitySummary{}, err
	}
	return g.VerifyFreshOnceJSON(raw, wire, sig, tr, o, p)
}

func (g *DurableDevelopmentReplayGuard) VerifyDatabaseFreshOnceJSON(raw, wire, sig []byte, tr DevelopmentTrust, d VerifiedDevelopmentDatabase, o DevelopmentFreshnessObservation, p DevelopmentFreshnessPolicy) (DevelopmentVulnerabilitySummary, error) {
	if err := d.validateObservation(tr, o); err != nil {
		return DevelopmentVulnerabilitySummary{}, err
	}
	return g.VerifyFreshOnceJSON(raw, wire, sig, tr, o, p)
}

func (d VerifiedDevelopmentDatabase) validateObservation(tr DevelopmentTrust, o DevelopmentFreshnessObservation) error {
	// Seconds are rounded down in the existing observation schema; require
	// scan start at or after the first whole second not before download.
	downloaded := d.downloadedAt.Unix()
	if d.downloadedAt.Nanosecond() != 0 {
		downloaded++
	}
	if !trivyDigest.MatchString(d.digest) || d.digest != tr.DatabaseSHA256 || d.digest != o.DatabaseSHA256 ||
		d.updatedAt.Unix() != o.DatabaseUpdatedAt || o.ScanStartedAt < downloaded ||
		tr.Now.IsZero() || !tr.Now.Before(d.nextUpdate) {
		return errors.New("development database freshness rejected")
	}
	return nil
}
