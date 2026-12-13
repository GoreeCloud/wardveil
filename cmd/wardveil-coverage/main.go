// wardveil-coverage reads an explicitly supplied assessment snapshot.
// It performs no discovery, network calls, persistence or enforcement.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/GoreeCloud/wardveil/internal/coverage"
)

func run(in io.Reader, out io.Writer, clock func() int64) error {
	raw, err := io.ReadAll(io.LimitReader(in, coverage.MaxSnapshotBytes+1))
	if err != nil || len(raw) > coverage.MaxSnapshotBytes {
		return errors.New("coverage input unavailable or oversized")
	}
	s, err := coverage.Decode(raw)
	if err != nil {
		return err
	}
	r, err := coverage.Evaluate(s, clock())
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(r)
}

func main() {
	if len(os.Args) != 1 {
		fmt.Fprintln(os.Stderr, "usage: wardveil-coverage < authorized-snapshot.json")
		os.Exit(2)
	}
	if err := run(os.Stdin, os.Stdout, func() int64 { return time.Now().Unix() }); err != nil {
		fmt.Fprintln(os.Stderr, "coverage evaluation failed")
		os.Exit(1)
	}
}
