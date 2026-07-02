package safe

import (
	"sync"
	"testing"
)

// TestGoRecoversPanic verifies the core F5 guarantee: a panic inside a safe.Go'd
// goroutine is recovered — the test process survives — and the panic is counted. Without
// the recover, this panic would propagate to the top of the goroutine and crash the whole
// test binary.
func TestGoRecoversPanic(t *testing.T) {
	before := Recovered()

	var wg sync.WaitGroup
	wg.Add(1)
	Go(nil, "test.panicker", func() {
		defer wg.Done()
		panic("boom")
	})
	wg.Wait()

	if got := Recovered(); got <= before {
		t.Fatalf("Recovered() = %d, want > %d (the panic must be counted)", got, before)
	}
	// Reaching here at all proves the process was not crashed by the panic.
}

// TestRecoverGuardRunsOtherDefers verifies Recover composes with sibling defers: a
// goroutine that defers Recover alongside cleanup (wg.Done here) still runs the cleanup
// and still contains the panic.
func TestRecoverGuardRunsOtherDefers(t *testing.T) {
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer Recover(nil, "test.guarded")
		defer wg.Done() // must run even though the body panics
		panic("kaboom")
	}()
	wg.Wait() // hangs (test fails) if wg.Done did not run before the panic was recovered
}

// TestGoRunsFnAndReturns verifies the non-panic path still executes fn.
func TestGoRunsFnAndReturns(t *testing.T) {
	done := make(chan struct{})
	Go(nil, "test.normal", func() { close(done) })
	<-done
}
