package lb

import (
	"sync"
	"testing"
	"time"
)

// TestEligibleReflectsAtomicMirrors is the semantic pin for the lock-free eligible():
// the FSM health flag and the passive-ejection deadline both drive eligibility through
// their atomic mirrors, so a health flip or an ejection is observed by eligible without
// taking b.mu.
func TestEligibleReflectsAtomicMirrors(t *testing.T) {
	now := time.Unix(1000, 0)
	b := &backend{id: "x", fsm: newHealthFSM(1, 1, true)}

	if !b.eligible(now) {
		t.Fatal("a healthy, un-ejected backend must be eligible")
	}

	// Ejection (threshold 1) makes it ineligible until the window passes.
	b.passiveFailure(1, now, 30*time.Second)
	if b.eligible(now) {
		t.Fatal("backend must be ineligible while ejected")
	}
	if !b.eligible(now.Add(31 * time.Second)) {
		t.Fatal("backend must be eligible again after the ejection window")
	}

	// A success clears the ejection immediately.
	b.passiveSuccess()
	if !b.eligible(now) {
		t.Fatal("passiveSuccess must clear the ejection deadline")
	}

	// A health-down flip (via the FSM under mu) makes it ineligible regardless of eject.
	b.mu.Lock()
	b.fsm.record(false) // window1/threshold1 -> down
	b.mu.Unlock()
	if b.eligible(now) {
		t.Fatal("an unhealthy backend must be ineligible")
	}
}

// TestEligibleLockFreeUnderConcurrentWriters runs many lock-free eligible() readers
// against concurrent health/ejection WRITERS (the FSM record under mu, passiveFailure,
// passiveSuccess). Under -race this proves the reader never touches unsynchronized
// state: every field eligible reads (fsm.up, ejectUntilNanos) is an atomic mirror kept
// current by the mu-holding writers.
func TestEligibleLockFreeUnderConcurrentWriters(t *testing.T) {
	now := time.Unix(2000, 0)
	b := &backend{id: "y", fsm: newHealthFSM(4, 2, true)}

	var wg sync.WaitGroup
	stop := make(chan struct{})

	// Readers: hammer the lock-free path.
	for r := 0; r < 8; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					_ = b.eligible(now)
				}
			}
		}()
	}

	// Writers: flip health and eject/recover.
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 5000; i++ {
				b.passiveFailure(2, now, 30*time.Second)
				b.mu.Lock()
				b.fsm.record(i%2 == 0)
				b.mu.Unlock()
				b.passiveSuccess()
			}
		}()
	}

	time.Sleep(100 * time.Millisecond)
	close(stop)
	wg.Wait()
}
