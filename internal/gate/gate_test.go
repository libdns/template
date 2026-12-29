package gate

import (
	"context"
	"testing"
)

func TestCancellationAndReuse(t *testing.T) {
	var g Gate
	if err := g.Acquire(t.Context()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := g.Acquire(ctx); err != context.Canceled {
		t.Fatalf("got %v", err)
	}
	g.Release()
	if err := g.Acquire(t.Context()); err != nil {
		t.Fatal(err)
	}
	g.Release()
}
