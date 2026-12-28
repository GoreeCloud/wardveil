// Package isolation evaluates bounded, externally collected synthetic observations.
// It does not collect traffic, authorize network access, or verify evidence provenance.
package isolation

import (
	"net"
	"net/url"
	"strconv"
	"strings"
)

const (
	MaxOrigins      = 32
	MaxObservations = 4096
)

// Policy identifies the explicit origins of an isolated test deployment.
// Each required origin must be observed; no other destination is admitted.
type Policy struct {
	RequiredOrigins []string
}

// Observation is an HTTPS destination recorded by an independent collector.
// It contains no URL path, query, credential, body, or personal record.
type Observation struct {
	Origin string
}

// Result intentionally omits destinations and other private evidence.
type Result struct {
	Accepted bool
	Reason   string
	Count    int
}

func origin(raw string) (string, bool) {
	if len(raw) == 0 || len(raw) > 300 || strings.TrimSpace(raw) != raw {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil ||
		u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		strings.Contains(raw, "#") || (u.Path != "" && u.Path != "/") || u.RawPath != "" {
		return "", false
	}
	host := strings.ToLower(u.Hostname())
	// Restrict this initial contract to ASCII DNS origins and IPv4.
	// IPv6 and non-HTTPS traffic are unsupported and therefore denied.
	if len(host) == 0 || len(host) > 253 || strings.Contains(host, ":") {
		return "", false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", false
			}
		}
	}
	// Reject ambiguous numeric DNS spellings (including alternate IPv4 forms).
	last := host[strings.LastIndex(host, ".")+1:]
	numeric := true
	for _, c := range last {
		if c < '0' || c > '9' {
			numeric = false
		}
	}
	if (numeric || strings.HasPrefix(last, "0x")) && net.ParseIP(host) == nil {
		return "", false
	}
	port := u.Port()
	if port == "" {
		if !strings.EqualFold(u.Host, host) {
			return "", false
		}
	} else {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port ||
			!strings.EqualFold(u.Host, host+":"+port) {
			return "", false
		}
	}
	if port == "" || port == "443" {
		return "https://" + host, true
	}
	return "https://" + host + ":" + port, true
}

// Evaluate rejects missing, partial or unexpected observations. An accepted result
// means only that the supplied bounded observation set matches this policy; it
// cannot establish that the collector was independent or captured all traffic.
func Evaluate(policy Policy, observations []Observation, captureComplete bool) Result {
	deny := func(reason string) Result { return Result{Reason: reason} }
	if len(policy.RequiredOrigins) == 0 || len(policy.RequiredOrigins) > MaxOrigins {
		return deny("invalid_policy")
	}
	required := make(map[string]bool, len(policy.RequiredOrigins))
	for _, raw := range policy.RequiredOrigins {
		o, ok := origin(raw)
		if !ok {
			return deny("invalid_policy")
		}
		if _, exists := required[o]; exists {
			return deny("duplicate_policy_origin")
		}
		required[o] = false
	}
	if !captureComplete || len(observations) == 0 || len(observations) > MaxObservations {
		return deny("incomplete_observation")
	}
	for _, record := range observations {
		o, ok := origin(record.Origin)
		if !ok {
			return deny("invalid_observation")
		}
		if _, admitted := required[o]; !admitted {
			return deny("unexpected_destination")
		}
		required[o] = true
	}
	for _, seen := range required {
		if !seen {
			return deny("required_destination_missing")
		}
	}
	return Result{Accepted: true, Reason: "supplied_observations_match", Count: len(observations)}
}
