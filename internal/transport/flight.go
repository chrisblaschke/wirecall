package transport

import (
	"context"
	"fmt"

	"github.com/chrisblaschke/wirecall/internal/contracts"
)

// A session owns one table per operation. The session mutex guards the table
// and waiter counts. Closing done publishes an immutable result to all callers.
type flights[K comparable, V any] map[K]*flight[V]

type flight[V any] struct {
	done    chan struct{}
	value   V
	err     error
	waiters int
	cancel  context.CancelFunc // nil after completion
}

// do coalesces identical work. Only successful results accepted by keep
// (nil means all successes) remain available for the rest of the session.
func (fs flights[K, V]) do(ctx context.Context, s *Session, key K, run func(context.Context) (V, error), keep func(V) bool) (V, error) {
	var zero V
	if ctx.Err() != nil {
		return zero, &contracts.NetError{Kind: contracts.ErrTimeout, Msg: "request canceled"}
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return zero, &contracts.NetError{Kind: contracts.ErrScope, Msg: "session closed"}
	}
	f := fs[key]
	if f != nil && f.cancel == nil {
		s.mu.Unlock()
		return f.value, f.err
	}
	if f == nil {
		work, cancel := context.WithCancel(context.WithoutCancel(ctx))
		f = &flight[V]{done: make(chan struct{}), cancel: cancel}
		fs[key] = f
		go func() {
			defer func() {
				if p := recover(); p != nil {
					f.err = &contracts.NetError{Kind: contracts.ErrUnreachable, Msg: fmt.Sprintf("internal transport error: %v", p)}
				}
				cancel()
				s.mu.Lock()
				if fs[key] == f && (f.err != nil || keep != nil && !keep(f.value)) {
					delete(fs, key)
				}
				f.cancel = nil
				close(f.done)
				s.mu.Unlock()
			}()
			f.value, f.err = run(work)
		}()
	}
	f.waiters++
	s.mu.Unlock()
	select {
	case <-f.done:
		return f.value, f.err
	case <-ctx.Done():
		s.mu.Lock()
		f.waiters--
		if f.waiters == 0 && f.cancel != nil {
			delete(fs, key)
			f.cancel()
		}
		s.mu.Unlock()
		return zero, &contracts.NetError{Kind: contracts.ErrTimeout, Msg: "request canceled"}
	}
}
