package httpapi

import (
	"context"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GoreeCloud/wardveil/internal/store"
)

func TestStatusCallersAreDecidedOneByOne(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "private"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	long := strings.Repeat("a", 4000)
	asked := 0
	answers := map[string]int{long: 200, "ended": 401, "unlisted": 403, "outage": 503, "unexpected": 0}
	server, err := NewWithStatusCallers(db, ingestToken, readToken, func(_ context.Context, token string) int {
		asked++
		return answers[token]
	})
	if err != nil {
		t.Fatal(err)
	}
	handler := server.Handler()
	for token, want := range map[string]int{long: 200, "ended": 401, "unlisted": 403, "outage": 503, "unexpected": 503, readToken: 503, ingestToken: 503} {
		response := request(handler, "GET", "/v1/status", token, nil)
		if response.Code != want {
			t.Errorf("%.12s: %d, want %d", token, response.Code, want)
		}
		if want != 200 && strings.Contains(response.Body.String(), "wardveil.status.v1") {
			t.Error("a refusal disclosed the status")
		}
	}
	before := asked
	for _, token := range []string{"", strings.Repeat("a", maxCallerToken+1)} {
		if got := request(handler, "GET", "/v1/status", token, nil).Code; got != http.StatusUnauthorized {
			t.Error("unusable token", got)
		}
	}
	// An allowed status caller gains nothing else.
	for _, method := range []string{"GET", "POST"} {
		if got := request(handler, method, "/v1/events", "ended", nil).Code; got != http.StatusForbidden {
			t.Error("status caller reached events", method, got)
		}
	}
	if asked != before {
		t.Error("the caller check was asked about an unusable request")
	}
	if _, err := NewWithStatusCallers(db, ingestToken, readToken, nil); err == nil {
		t.Error("accepted a missing check")
	}
}
