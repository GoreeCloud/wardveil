package store

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/GoreeCloud/wardveil/internal/core"
)

func TestClosedWriterCannotAcknowledgeReplayOrAppend(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	e := core.EventInput{SchemaVersion: core.SchemaVersion, Source: "fixture", SourceEventID: "first", EventType: "scan", Severity: "info", AssetID: "fixture", OccurredAt: time.Now().UTC()}
	if _, created, err := s.Add(e); !created || err != nil {
		t.Fatal("fixture append failed")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if s.Writable() {
		t.Fatal("closed journal reported writable")
	}
	if _, created, err := s.Add(e); created || !errors.Is(err, ErrClosed) {
		t.Fatal("closed writer acknowledged replay")
	}
	e.SourceEventID = "second"
	if _, created, err := s.Add(e); created || !errors.Is(err, ErrClosed) {
		t.Fatal("closed writer acknowledged append")
	}
	fresh, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	if _, created, err := fresh.Add(e); !created || err != nil {
		t.Fatal("fresh writer failed")
	}
	if len(fresh.List(10)) != 2 {
		t.Fatal("unexpected recovered history")
	}
}
