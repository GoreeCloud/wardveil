package core

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

// canonicalJSONField is the Unicode simple-fold key used by encoding/json
// when matching object names to exported Go struct fields. A map avoids
// pairwise comparisons against many untrusted journal keys.
func canonicalJSONField(key string) string {
	return strings.Map(func(r rune) rune {
		minimum := r
		for next := unicode.SimpleFold(r); next != r; next = unicode.SimpleFold(next) {
			if next < minimum {
				minimum = next
			}
		}
		return minimum
	}, key)
}

// HasAmbiguousFlatJSONKeys checks the top-level object for malformed JSON,
// invalid UTF-8 and duplicate Unicode-folded keys. Values may have any
// valid JSON shape; callers validate their own schema and any nested objects.
func HasAmbiguousFlatJSONKeys(raw []byte) bool {
	return invalidFlatJSONObject(raw, false)
}

// HasInvalidEventWireShape additionally requires string-valued fields,
// as specified by Event and EventInput. Do not use it for other schemas.
func HasInvalidEventWireShape(raw []byte) bool {
	return invalidFlatJSONObject(raw, true)
}

func invalidFlatJSONObject(raw []byte, stringsOnly bool) bool {
	if !utf8.Valid(raw) {
		return true
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	start, err := decoder.Token()
	if err != nil || start != json.Delim('{') {
		return true
	}
	seen := make(map[string]struct{})
	for decoder.More() {
		name, err := decoder.Token()
		if err != nil {
			return true
		}
		key, ok := name.(string)
		if !ok {
			return true
		}
		normalized := canonicalJSONField(key)
		if _, duplicate := seen[normalized]; duplicate {
			return true
		}
		seen[normalized] = struct{}{}
		if stringsOnly {
			value, err := decoder.Token()
			if err != nil {
				return true
			}
			if _, ok := value.(string); !ok {
				return true
			}
		} else {
			var value json.RawMessage
			if err := decoder.Decode(&value); err != nil {
				return true
			}
		}
	}
	end, err := decoder.Token()
	if err != nil || end != json.Delim('}') {
		return true
	}
	// These APIs accept exactly one JSON object, not a concatenated stream.
	_, err = decoder.Token()
	return err != io.EOF
}
