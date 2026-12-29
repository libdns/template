// Package gate provides cancelable operation serialization.
package gate

import (
	"context"
	"sync"
)

// Gate serializes zone mutations while still allowing callers to
// cancel while waiting for another provider operation to finish.
type Gate struct {
	once sync.Once
	sem  chan struct{}
}

// Acquire waits for exclusive access or cancellation.
func (g *Gate) Acquire(ctx context.Context) error {
	g.once.Do(func() {
		g.sem = make(chan struct{}, 1)
		g.sem <- struct{}{}
	})
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-g.sem:
		return nil
	}
}

// Release returns access after a successful Acquire.
func (g *Gate) Release() {
	g.sem <- struct{}{}
}
