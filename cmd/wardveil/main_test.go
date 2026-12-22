package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/GoreeCloud/wardveil/internal/store"
)

func TestSharedStatusTokenCannotSkipTheCallerDecision(t *testing.T) {
	data, err := store.Open(filepath.Join(t.TempDir(), "private"))
	if err != nil {
		t.Fatal(err)
	}
	defer data.Close()
	t.Setenv("WARDVEIL_INGEST_TOKEN", strings.Repeat("i", 32))
	t.Setenv("WARDVEIL_READ_TOKEN", strings.Repeat("r", 32))
	t.Setenv("WARDVEIL_STATUS_TOKEN", strings.Repeat("s", 32))
	if _, err := newAPI(data); err != nil {
		t.Fatal("shared token alone", err)
	}
	t.Setenv("WARDVEIL_STATUS_CALLERS", filepath.Join(t.TempDir(), "missing.json"))
	if _, err := newAPI(data); err == nil || !strings.Contains(err.Error(), "not both") {
		t.Fatal("both accepted", err)
	}
	t.Setenv("WARDVEIL_STATUS_TOKEN", "")
	if _, err := newAPI(data); err == nil {
		t.Fatal("started without a readable caller list")
	}
}
