package server

import (
	"sync"
	"testing"
)

// TestCoalescerWinnerWaiterSameKey pins the core single-flight contract on ONE key
// (which lives in ONE shard): the first caller is the winner, every concurrent caller
// for the same key is a waiter that shares the winner's *fetchCall, and finish wakes
// them all with the winner's success flag.
func TestCoalescerWinnerWaiterSameKey(t *testing.T) {
	c := newFetchCoalescer()
	call, winner := c.enter("/k")
	if !winner {
		t.Fatal("first enter must be the winner")
	}
	call2, winner2 := c.enter("/k")
	if winner2 {
		t.Fatal("second enter on same key must be a waiter")
	}
	if call2 != call {
		t.Fatal("waiter must share the winner's fetchCall")
	}

	waited := make(chan bool, 1)
	go func() {
		<-call2.done
		waited <- call2.succeeded
	}()
	c.finish("/k", call, true)
	if got := <-waited; !got {
		t.Fatal("waiter must observe succeeded=true after finish")
	}

	// After finish the key is free again: a fresh caller is a new winner.
	if _, w := c.enter("/k"); !w {
		t.Fatal("after finish the key must be re-enterable as a new winner")
	}
}

// TestCoalescerCrossShardIndependent proves keys landing on DIFFERENT shards are
// independent winners (no false coalescing across shards) and, conversely, that the
// same key always routes to the same shard so its handshake is unaffected by sharding.
func TestCoalescerCrossShardIndependent(t *testing.T) {
	c := newFetchCoalescer()

	// Find two keys that hash to different shards so we exercise the cross-shard path.
	var a, b string
	for i := 0; i < 10_000; i++ {
		k := "/obj/" + itoa(i)
		if a == "" {
			a = k
			continue
		}
		if coalesceShardIndex(k) != coalesceShardIndex(a) {
			b = k
			break
		}
	}
	if b == "" {
		t.Fatal("could not find two keys on different shards")
	}
	if coalesceShardIndex(a) == coalesceShardIndex(b) {
		t.Fatal("test keys share a shard")
	}

	// Distinct keys => both are winners (each holds its own shard's slot).
	ca, wa := c.enter(a)
	cb, wb := c.enter(b)
	if !wa || !wb {
		t.Fatalf("distinct keys must both win: a=%v b=%v", wa, wb)
	}
	if ca == cb {
		t.Fatal("distinct keys must not share a fetchCall")
	}
	// A second enter for each is still a waiter on the SAME call (same-shard, same key).
	if _, w := c.enter(a); w {
		t.Fatal("second enter on a must be a waiter")
	}
	c.finish(a, ca, false)
	c.finish(b, cb, true)
	if ca.succeeded {
		t.Fatal("a finished with succeeded=false")
	}
	if !cb.succeeded {
		t.Fatal("b finished with succeeded=true")
	}
}

// TestCoalescerConcurrentHerdOneWinner is the stress spec: N goroutines racing the
// same cold key must yield EXACTLY one winner; the rest are waiters. Run under -race.
func TestCoalescerConcurrentHerdOneWinner(t *testing.T) {
	c := newFetchCoalescer()
	const n = 256
	var winners int64
	var mu sync.Mutex
	var call *fetchCall
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			cc, win := c.enter("/herd")
			if win {
				mu.Lock()
				winners++
				call = cc
				mu.Unlock()
			}
		}()
	}
	close(start)
	wg.Wait()
	if winners != 1 {
		t.Fatalf("herd produced %d winners, want exactly 1", winners)
	}
	c.finish("/herd", call, true)
}

// TestSingleFlightShardedAdmission checks the background single-flight admits exactly
// one holder per key, releases on end, and treats different keys independently even
// when they hash to different shards.
func TestSingleFlightShardedAdmission(t *testing.T) {
	s := newSingleFlight()
	if !s.begin("/x") {
		t.Fatal("first begin must acquire")
	}
	if s.begin("/x") {
		t.Fatal("second begin on held key must be refused")
	}
	// A different key is independent.
	if !s.begin("/y") {
		t.Fatal("begin on a different key must acquire")
	}
	s.end("/x")
	if !s.begin("/x") {
		t.Fatal("after end the key must be re-acquirable")
	}
	s.end("/x")
	s.end("/y")
}
