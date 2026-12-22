package callers

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"encoding/pem"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

type claims map[string]any

func ignore(string) {}

// space is a disposable stand-in for one Identity Space, with synthetic keys.
type space struct {
	*httptest.Server
	t       *testing.T
	key     *rsa.PrivateKey
	answer  atomic.Pointer[claims]
	outage  atomic.Bool
	checked atomic.Int64
}

func newSpace(t *testing.T) *space {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	s := &space{t: t, key: key}
	s.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var out any
		switch strings.TrimPrefix(r.URL.Path, "/realms/fixture") {
		case "/.well-known/openid-configuration":
			out = claims{"issuer": s.issuer(), "jwks_uri": s.issuer() + "/certs", "introspection_endpoint": s.issuer() + "/introspect"}
		case "/certs":
			out = jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k", Algorithm: "RS256", Use: "sig"}}}
		case "/introspect":
			s.checked.Add(1)
			id, secret, _ := r.BasicAuth()
			if s.outage.Load() || id != "wardveil-api" || secret != "synthetic" {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			out = s.answer.Load()
		}
		_ = json.NewEncoder(w).Encode(out)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *space) issuer() string { return s.URL + "/realms/fixture" }

// token signs an exchanged token and makes it live. Nil removes a claim.
func (s *space) token(changes claims) string {
	s.t.Helper()
	now := time.Now().Unix()
	c := claims{"iss": s.issuer(), "aud": "wardveil-api", "sub": "person-1", "client_id": "mesh-api", "azp": "mesh-api",
		"scope": "wardveil.status.read", "jti": "j", "iat": now, "exp": now + 300, "auth_time": now}
	maps.Copy(c, changes)
	for name, value := range c {
		if value == nil {
			delete(c, name)
		}
	}
	live := claims{"active": true, "iss": c["iss"], "sub": c["sub"], "client_id": c["client_id"], "jti": c["jti"], "scope": c["scope"]}
	s.answer.Store(&live)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: s.key}, (&jose.SignerOptions{}).WithHeader("kid", "k").WithType("at+jwt"))
	if err != nil {
		s.t.Fatal(err)
	}
	body, _ := json.Marshal(c)
	object, err := signer.Sign(body)
	if err != nil {
		s.t.Fatal(err)
	}
	text, _ := object.CompactSerialize()
	return text
}

func (s *space) file(changes claims, mode os.FileMode) string {
	s.t.Helper()
	dir := s.t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}), 0o600); err != nil {
		s.t.Fatal(err)
	}
	c := claims{"issuer": s.issuer(), "secret": "synthetic", "ca_file": ca, "intermediaries": []string{"mesh-api"}, "readers": []string{"person-1", "service-1"}}
	maps.Copy(c, changes)
	raw, _ := json.Marshal(c)
	path := filepath.Join(dir, "callers.json")
	if err := os.WriteFile(path, raw, mode); err != nil {
		s.t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		s.t.Fatal(err)
	}
	return path
}

func TestWardveilDecidesForTheRealCaller(t *testing.T) {
	s := newSpace(t)
	r, err := Load(t.Context(), s.file(nil, 0o600), ignore)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	for name, c := range map[string]struct {
		changes claims
		want    int
	}{
		"listed person":              {nil, 200},
		"listed service account":     {claims{"sub": "service-1", "auth_time": nil}, 200},
		"unlisted person":            {claims{"sub": "person-2"}, 403},
		"intermediary itself":        {claims{"sub": "mesh-api"}, 403},
		"token for Mesh":             {claims{"aud": "mesh-api", "client_id": "mesh-desktop", "azp": "mesh-desktop"}, 401},
		"unlisted intermediary":      {claims{"client_id": "relay-api", "azp": "relay-api"}, 401},
		"other scope":                {claims{"scope": "wardveil.events.read"}, 403},
		"other Space":                {claims{"iss": "https://identity.example.invalid/realms/other"}, 401},
		"expired":                    {claims{"iat": now - 200, "exp": now - 10}, 401},
		"actor chain, not supported": {claims{"act": claims{"sub": "x"}}, 401},
	} {
		if got := r.Check(t.Context(), s.token(c.changes)); got != c.want {
			t.Errorf("%s: %d, want %d", name, got, c.want)
		}
	}
	token := s.token(nil)
	s.answer.Store(&claims{"active": false})
	if got := r.Check(t.Context(), token); got != 401 {
		t.Error("ended token accepted", got)
	}
	s.outage.Store(true)
	if got := r.Check(t.Context(), token); got != 503 {
		t.Error("an outage became a decision", got)
	}
	checked := s.checked.Load()
	if got := r.Check(t.Context(), "not-a-token"); got != 401 || s.checked.Load() != checked {
		t.Error("an unusable token was sent to Identity", got)
	}
}

func TestLoadRefusesUnsafeConfiguration(t *testing.T) {
	s := newSpace(t)
	for name, changes := range map[string]claims{
		"no readers":         {"readers": []string{}},
		"empty reader":       {"readers": []string{""}},
		"no intermediary":    {"intermediaries": nil},
		"empty intermediary": {"intermediaries": []string{""}},
		"no secret":          {"secret": ""},
		"plain HTTP":         {"issuer": strings.Replace(s.issuer(), "https", "http", 1)},
		"missing CA":         {"ca_file": "/nonexistent"},
		"untrusted issuer":   {"ca_file": ""},
		"unknown field":      {"reader": "person-2"},
	} {
		if _, err := Load(t.Context(), s.file(changes, 0o600), ignore); err == nil {
			t.Error("accepted", name)
		} else if strings.Contains(err.Error(), "synthetic") {
			t.Error("credential in error", name)
		}
	}
	for _, mode := range []os.FileMode{0o640, 0o604, 0o620} {
		if _, err := Load(t.Context(), s.file(nil, mode), ignore); err == nil {
			t.Errorf("accepted mode %o", mode)
		}
	}
	if _, err := Load(t.Context(), t.TempDir(), ignore); err == nil {
		t.Error("accepted a folder")
	}
}

func TestRefusalsAreLoggedWithoutNamingAnyone(t *testing.T) {
	s := newSpace(t)
	var lines []string
	r, err := Load(t.Context(), s.file(nil, 0o600), func(line string) { lines = append(lines, line) })
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	r.now = func() time.Time { return now }
	stranger := s.token(claims{"sub": "person-2"})
	for range 5 {
		r.Check(t.Context(), stranger)
	}
	r.Check(t.Context(), "not-a-token")
	r.Check(t.Context(), s.token(nil)) // Allowed: no line.
	now = now.Add(logEvery)
	r.Check(t.Context(), s.token(claims{"sub": "person-2"}))
	now = now.Add(-time.Hour) // A clock that moves back must not silence the log.
	r.Check(t.Context(), s.token(claims{"sub": "person-2"}))
	want := []string{"status read refused: status=403 reason=not_listed", "status read refused: status=401 reason=format",
		"status read refused: status=403 reason=not_listed earlier_unlogged=4", "status read refused: status=403 reason=not_listed"}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("%q", lines)
	}
	if _, err := Load(t.Context(), s.file(nil, 0o600), nil); err == nil {
		t.Fatal("refusals could be lost silently")
	}
}
