// Package callers lets Wardveil decide who may read its status.
//
// GoreeCloud Identity proves who is calling. Wardveil keeps its own list of
// allowed subjects, so neither Identity nor Mesh can grant access here.
package callers

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/GoreeCloud/identity/integrations/oidc/accesstoken"
)

const (
	audience    = "wardveil-api"
	statusScope = "wardveil.status.read"
	maxFile     = 64 * 1024
)

var errConfig = errors.New("invalid status caller configuration")

type config struct {
	Issuer         string   `json:"issuer"`         // One Identity Space.
	KeyFile        string   `json:"key_file"`       // Wardveil's own key. No shared secret is accepted.
	CAFile         string   `json:"ca_file"`        // Optional. Empty uses the system roots.
	Intermediaries []string `json:"intermediaries"` // Services that may call for someone, such as mesh-api.
	Readers        []string `json:"readers"`        // Subjects of the allowed people and service accounts.
}

// Readers holds Wardveil's decision about its status callers.
type Readers struct {
	verifier *accesstoken.Verifier
	allowed  map[string]bool
	log      func(string)
	now      func() time.Time

	mu       sync.Mutex
	refusals map[string]*refusals
}

// refusals counts one reason between two log lines.
type refusals struct {
	logged time.Time
	silent int
}

// logEvery limits the log to one line per reason, so that nobody can fill it.
const logEvery = time.Minute

// Load reads a private configuration file and connects to its issuer. Refusals
// go to log as one short line.
func Load(ctx context.Context, path string, log func(string)) (*Readers, error) {
	if log == nil {
		return nil, errConfig
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, errConfig
	}
	defer file.Close()
	// The file decides who has access, so nobody else may read or change it.
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("status caller configuration must be a private regular file")
	}
	raw, err := io.ReadAll(io.LimitReader(file, maxFile+1))
	if err != nil || len(raw) > maxFile {
		return nil, errConfig
	}
	var c config
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&c) != nil || decoder.Decode(new(any)) != io.EOF || len(c.Intermediaries) == 0 || len(c.Readers) == 0 {
		return nil, errConfig
	}
	key, err := accesstoken.LoadClientKey(c.KeyFile)
	if err != nil || !filepath.IsAbs(c.KeyFile) {
		return nil, errors.New("status caller key must be an absolute path to a private P-256 key file")
	}
	settings := accesstoken.Config{Issuer: c.Issuer, Audience: audience, Key: key, Callers: map[string]accesstoken.CallerType{}}
	for _, id := range c.Intermediaries {
		settings.Callers[id] = accesstoken.Intermediary
	}
	allowed := map[string]bool{}
	for _, subject := range c.Readers {
		if subject == "" {
			return nil, errConfig
		}
		allowed[subject] = true
	}
	if c.CAFile != "" {
		pem, err := os.ReadFile(c.CAFile)
		settings.RootCAs = x509.NewCertPool()
		if err != nil || !settings.RootCAs.AppendCertsFromPEM(pem) {
			return nil, errConfig
		}
	}
	verifier, err := accesstoken.Connect(ctx, settings)
	if err != nil {
		return nil, errors.New("status caller issuer unavailable or invalid")
	}
	return &Readers{verifier: verifier, allowed: allowed, log: log, now: time.Now, refusals: map[string]*refusals{}}, nil
}

// Check returns 200 only for a live token whose subject is on Wardveil's list.
// Otherwise it returns 401, 403, or 503 when Identity cannot answer.
func (r *Readers) Check(ctx context.Context, token string) int {
	caller, err := r.verifier.VerifyOnline(ctx, token, statusScope)
	var denied *accesstoken.Denied
	switch {
	case errors.As(err, &denied):
		return r.refuse(denied.Status(), denied.Reason)
	case err != nil:
		return r.refuse(http.StatusServiceUnavailable, "configuration")
	case !r.allowed[caller.Subject]:
		return r.refuse(http.StatusForbidden, "not_listed")
	}
	return http.StatusOK
}

// refuse logs the first refusal for a reason, then counts more of the same for
// a minute. Reasons are fixed words. The line names no caller and no token.
func (r *Readers) refuse(status int, reason string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	seen, now := r.refusals[reason], r.now()
	if seen == nil {
		seen = &refusals{}
		r.refusals[reason] = seen
	} else if passed := now.Sub(seen.logged); passed >= 0 && passed < logEvery {
		seen.silent++
		return status
	}
	line := fmt.Sprintf("status read refused: status=%d reason=%s", status, reason)
	if seen.silent > 0 {
		line += fmt.Sprintf(" earlier_unlogged=%d", seen.silent)
	}
	seen.logged, seen.silent = now, 0
	r.log(line)
	return status
}
