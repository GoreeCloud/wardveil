package coverage

import (
	"encoding/json"
	"errors"
	"unicode/utf8"

	"github.com/GoreeCloud/wardveil/internal/core"
)

const MaxSnapshotBytes = 4 * 1024 * 1024

// object requires exact semantic field names and rejects unknown, duplicate,
// folded-alias and null values at every schema object boundary.
func object(raw []byte, names ...string) (map[string]json.RawMessage, error) {
	reject := errors.New("invalid coverage wire snapshot")
	if core.HasAmbiguousFlatJSONKeys(raw) {
		return nil, reject
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || len(fields) != len(names) {
		return nil, reject
	}
	for _, name := range names {
		v, ok := fields[name]
		if !ok || string(v) == "null" {
			return nil, reject
		}
	}
	return fields, nil
}

func Decode(raw []byte) (Snapshot, error) {
	reject := errors.New("invalid coverage wire snapshot")
	if len(raw) == 0 || len(raw) > MaxSnapshotBytes || !utf8.Valid(raw) {
		return Snapshot{}, reject
	}
	top, err := object(raw, "version", "assets", "evidence")
	if err != nil {
		return Snapshot{}, reject
	}
	var assets, evidence []json.RawMessage
	if json.Unmarshal(top["assets"], &assets) != nil || len(assets) == 0 || len(assets) > MaxAssets ||
		json.Unmarshal(top["evidence"], &evidence) != nil || evidence == nil || len(evidence) > MaxChecks {
		return Snapshot{}, reject
	}
	for _, a := range assets {
		fields, err := object(a, "id", "revision_sha256", "policy_sha256", "required")
		if err != nil {
			return Snapshot{}, reject
		}
		var req []json.RawMessage
		if json.Unmarshal(fields["required"], &req) != nil || len(req) == 0 || len(req) > 8 {
			return Snapshot{}, reject
		}
		for _, r := range req {
			if _, err := object(r, "scope", "max_age_seconds"); err != nil {
				return Snapshot{}, reject
			}
		}
	}
	for _, e := range evidence {
		if _, err := object(e, "asset_id", "scope", "revision_sha256", "policy_sha256", "evidence_sha256", "observed_at", "valid_until", "outcome", "findings"); err != nil {
			return Snapshot{}, reject
		}
	}
	var s Snapshot
	if json.Unmarshal(raw, &s) != nil {
		return Snapshot{}, reject
	}
	return s, nil
}
