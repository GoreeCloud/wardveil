package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/GoreeCloud/wardveil/internal/core"
	"github.com/GoreeCloud/wardveil/internal/store"
)

type Server struct {
	store         *store.Store
	ingestHash    [32]byte
	readHash      [32]byte
	statusHash    [32]byte
	statusEnabled bool
	statusCheck   StatusCheck
}

// StatusCheck decides about one status caller from its Identity token. It
// returns 200 to allow, or the HTTP status of the refusal.
type StatusCheck func(ctx context.Context, token string) int

// New preserves the legacy two-scope API with no status route.
func New(data *store.Store, ingestToken, readToken string) (*Server, error) {
	return NewWithStatus(data, ingestToken, readToken, "")
}

// NewWithStatus opts a development instance into a separate, status-only scope.
// It never gives a status reader event-read or event-ingest permissions.
// An empty status token leaves the route unregistered (HTTP 404).
func NewWithStatus(data *store.Store, ingestToken, readToken, statusToken string) (*Server, error) {
	if data == nil || len(ingestToken) < 32 || len(readToken) < 32 || ingestToken == readToken {
		return nil, errors.New("distinct ingest and read tokens of at least 32 bytes are required")
	}
	if statusToken != "" && (len(statusToken) < 32 || len(statusToken) > 1024 ||
		statusToken == ingestToken || statusToken == readToken) {
		return nil, errors.New("status token must be distinct and 32..1024 bytes")
	}
	server := &Server{
		store:      data,
		ingestHash: sha256.Sum256([]byte(ingestToken)),
		readHash:   sha256.Sum256([]byte(readToken)),
	}
	if statusToken != "" {
		server.statusHash = sha256.Sum256([]byte(statusToken))
		server.statusEnabled = true
	}
	return server, nil
}

// NewWithStatusCallers opts into the status route with a decision about each
// caller. No shared status token exists then, so nothing can skip the decision.
func NewWithStatusCallers(data *store.Store, ingestToken, readToken string, check StatusCheck) (*Server, error) {
	if check == nil {
		return nil, errors.New("a status caller check is required")
	}
	server, err := New(data, ingestToken, readToken)
	if err != nil {
		return nil, err
	}
	server.statusCheck, server.statusEnabled = check, true
	return server, nil
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	if s.statusEnabled {
		mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, r *http.Request) {
			// Authorize before returning any journal-writability signal.
			if !s.authorizeStatus(w, r) {
				return
			}
			if r.URL.RawQuery != "" || r.URL.ForceQuery || r.ContentLength > 0 || len(r.TransferEncoding) != 0 {
				problem(w, http.StatusBadRequest, "status request must not contain query or body")
				return
			}
			// Fixed, source-owned wire contract. No event content or actor identity.
			state := "ok"
			code := http.StatusOK
			if !s.store.Writable() {
				state = "degraded"
				code = http.StatusServiceUnavailable
			}
			send(w, code, struct {
				SchemaVersion string `json:"schema_version"`
				State         string `json:"state"`
				ObservedAt    string `json:"observed_at"`
			}{
				SchemaVersion: "wardveil.status.v1",
				State:         state,
				ObservedAt:    time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
			})
		})
	}
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if !s.store.Writable() {
			problem(w, http.StatusServiceUnavailable, "event ingestion unavailable")
			return
		}
		send(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("POST /v1/events", func(w http.ResponseWriter, r *http.Request) {
		if !s.authorize(w, r, s.ingestHash) {
			return
		}
		mediatype, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mediatype != "application/json" {
			problem(w, http.StatusUnsupportedMediaType, "application/json required")
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
		if err != nil {
			decodeError(w, err)
			return
		}
		if core.HasInvalidEventWireShape(raw) {
			problem(w, http.StatusBadRequest, "duplicate or invalid JSON event fields")
			return
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		var input core.EventInput
		if err := dec.Decode(&input); err != nil {
			decodeError(w, err)
			return
		}
		var extra any
		if err := dec.Decode(&extra); err != io.EOF {
			// The decoder may discover a body limit while checking for
			// trailing JSON or whitespace. Preserve the 413 classification.
			var max *http.MaxBytesError
			if errors.As(err, &max) {
				problem(w, http.StatusRequestEntityTooLarge, "request too large")
			} else {
				problem(w, http.StatusBadRequest, "one JSON object required")
			}
			return
		}
		if err := input.Validate(time.Now().UTC()); err != nil {
			problem(w, http.StatusUnprocessableEntity, err.Error())
			return
		}
		event, created, err := s.store.Add(input)
		if err != nil {
			if errors.Is(err, store.ErrClosed) {
				problem(w, http.StatusServiceUnavailable, "event journal closed")
				return
			}
			if errors.Is(err, store.ErrUncertain) {
				problem(w, http.StatusServiceUnavailable, "event journal requires operator recovery")
				return
			}
			if errors.Is(err, store.ErrConflict) {
				problem(w, http.StatusConflict, "conflicting source event")
				return
			}
			if errors.Is(err, store.ErrFull) {
				problem(w, http.StatusInsufficientStorage, "development event capacity reached")
				return
			}
			problem(w, http.StatusInternalServerError, "event could not be saved")
			return
		}
		status := http.StatusOK
		if created {
			status = http.StatusCreated
		}
		send(w, status, map[string]any{"event": event, "created": created})
	})
	mux.HandleFunc("GET /v1/events", func(w http.ResponseWriter, r *http.Request) {
		if !s.authorize(w, r, s.readHash) {
			return
		}
		// URL.Query silently drops malformed fields. Never return private
		// event data from a request whose entire query cannot be parsed.
		query, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil {
			problem(w, http.StatusBadRequest, "invalid query")
			return
		}
		for k := range query {
			if k != "limit" {
				problem(w, http.StatusBadRequest, "unknown query parameter")
				return
			}
		}
		limit := 25
		if values, ok := query["limit"]; ok {
			if len(values) != 1 {
				problem(w, http.StatusBadRequest, "invalid limit")
				return
			}
			value, err := strconv.Atoi(values[0])
			if err != nil || value < 1 || value > 100 {
				problem(w, http.StatusBadRequest, "limit must be 1..100")
				return
			}
			limit = value
		}
		send(w, http.StatusOK, map[string]any{"events": s.store.List(limit)})
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		mux.ServeHTTP(w, r)
	})
}

func (s *Server) authorizeStatus(w http.ResponseWriter, r *http.Request) bool {
	if s.statusCheck == nil {
		return s.authorize(w, r, s.statusHash)
	}
	token, ok := bearer(w, r, maxCallerToken)
	if !ok {
		return false
	}
	switch s.statusCheck(r.Context(), token) {
	case http.StatusOK:
		return true
	case http.StatusUnauthorized:
		problem(w, http.StatusUnauthorized, "valid access token required")
	case http.StatusForbidden:
		problem(w, http.StatusForbidden, "access denied")
	default:
		problem(w, http.StatusServiceUnavailable, "caller cannot be checked now")
	}
	return false
}

// Identity tokens are signed and longer than the static credentials.
const (
	maxStaticToken = 1024
	maxCallerToken = 8192
)

// bearer returns the only bearer token of a request, or answers 401.
func bearer(w http.ResponseWriter, r *http.Request, limit int) (string, bool) {
	values := r.Header.Values("Authorization")
	if len(values) == 1 {
		if parts := strings.Fields(values[0]); len(parts) == 2 && parts[0] == "Bearer" && len(parts[1]) <= limit {
			return parts[1], true
		}
	}
	problem(w, http.StatusUnauthorized, "bearer token required")
	return "", false
}

func (s *Server) authorize(w http.ResponseWriter, r *http.Request, expected [32]byte) bool {
	token, ok := bearer(w, r, maxStaticToken)
	if !ok {
		return false
	}
	actual := sha256.Sum256([]byte(token))
	if subtle.ConstantTimeCompare(actual[:], expected[:]) != 1 {
		problem(w, http.StatusForbidden, "access denied")
		return false
	}
	return true
}

func decodeError(w http.ResponseWriter, err error) {
	var max *http.MaxBytesError
	if errors.As(err, &max) {
		problem(w, http.StatusRequestEntityTooLarge, "request too large")
		return
	}
	problem(w, http.StatusBadRequest, "invalid JSON event")
}
func problem(w http.ResponseWriter, status int, message string) {
	send(w, status, map[string]string{"error": message})
}
func send(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
