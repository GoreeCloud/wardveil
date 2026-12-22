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
	"io"
	"net/http"
	"os"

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
	Secret         string   `json:"secret"`         // Wardveil's own Identity credential.
	CAFile         string   `json:"ca_file"`        // Optional. Empty uses the system roots.
	Intermediaries []string `json:"intermediaries"` // Services that may call for someone, such as mesh-api.
	Readers        []string `json:"readers"`        // Subjects of the allowed people and service accounts.
}

// Readers holds Wardveil's decision about its status callers.
type Readers struct {
	verifier *accesstoken.Verifier
	allowed  map[string]bool
}

// Load reads a private configuration file and connects to its issuer.
func Load(ctx context.Context, path string) (*Readers, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, errConfig
	}
	defer file.Close()
	// The file holds a credential, so nobody else may read or change it.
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
	settings := accesstoken.Config{Issuer: c.Issuer, Audience: audience, Secret: c.Secret, Callers: map[string]accesstoken.CallerType{}}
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
	return &Readers{verifier, allowed}, nil
}

// Check returns 200 only for a live token whose subject is on Wardveil's list.
// Otherwise it returns 401, 403, or 503 when Identity cannot answer.
func (r *Readers) Check(ctx context.Context, token string) int {
	caller, err := r.verifier.VerifyOnline(ctx, token, statusScope)
	var denied *accesstoken.Denied
	switch {
	case errors.As(err, &denied):
		return denied.Status()
	case err != nil:
		return http.StatusServiceUnavailable
	case !r.allowed[caller.Subject]:
		return http.StatusForbidden
	}
	return http.StatusOK
}
