package main

import (
	"context"
	"errors"
	"log/slog"
	"testing"
)

type fakeRecoverer struct {
	n   int
	err error
}

func (f fakeRecoverer) RecoverInterrupted(context.Context) (int, error) { return f.n, f.err }

func TestRecoverOnStartFailsStartup(t *testing.T) {
	boom := errors.New("db down")
	if err := recoverOnStart(context.Background(), slog.Default(), fakeRecoverer{err: boom}); !errors.Is(err, boom) {
		t.Fatalf("recovery error must fail startup, got %v", err)
	}
	if err := recoverOnStart(context.Background(), slog.Default(), fakeRecoverer{n: 2}); err != nil {
		t.Fatal(err)
	}
}
