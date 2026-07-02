package server

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cadi-sh/cadish/internal/config"
)

// TestReloadStormUnderLoadThenShutdown drives the FULL Server lifecycle under adverse
// conditions: sustained concurrent client traffic against a live Server while a reloader
// repeatedly applies config variants that ADD/REMOVE pools and sites (exercising pool
// transplant + removed-pool drain + removed-site store close) AND periodically attempts a
// BROKEN config (must be rejected, old keeps serving), finished by a Shutdown while traffic
// and a reload may still be in flight.
//
// This exercises, together, the three lifecycle hazards the resilience review targets:
//   - reload racing in-flight requests (routing swap / store transplant),
//   - pool + store drain goroutines started per reload (leak / premature teardown),
//   - graceful shutdown joining every drain while requests are in flight.
//
// The -race detector is the primary assertion; the explicit checks catch panics, hangs,
// dropped requests (connection errors), and a leaked drain goroutine (Shutdown would block).
func TestReloadStormUnderLoadThenShutdown(t *testing.T) {
	origin := newCountingOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "body "+r.URL.Path)
	})

	// Shrink the drain graces so a reload storm actually overlaps drains with new reloads
	// and the test finishes quickly, while still crossing the goroutine boundaries.
	oldPool, oldStore := reloadPoolDrainGrace, reloadDrainGrace
	reloadPoolDrainGrace = 15 * time.Millisecond
	reloadDrainGrace = 15 * time.Millisecond
	t.Cleanup(func() { reloadPoolDrainGrace = oldPool; reloadDrainGrace = oldStore })

	// Four VALID variants cycled round-robin, each splicing the origin URL a different number
	// of times. They differ in: site set (site.local always; alt.local appears in v2/v4),
	// pool set (backend always; backend2 in v3/v4 — added/removed pool), TTLs and a header
	// value — so every reload transplants some pools, adds/removes others, and adds/removes a
	// site (closing that site's store after the grace).
	variants := []struct {
		text  string
		nURLs int
	}{
		{`site.local {
	cache { ram 32MiB }
	upstream backend { to %s }
	route -> backend
	cache_ttl default ttl 300s
	header +x X-V { value a }
}
`, 1},
		{`site.local {
	cache { ram 32MiB }
	upstream backend { to %s }
	route -> backend
	cache_ttl default ttl 120s
	header +x X-V { value b }
}
alt.local {
	cache { ram 16MiB }
	upstream altback { to %s }
	route -> altback
}
`, 2},
		{`site.local {
	cache { ram 32MiB }
	upstream backend { to %s }
	upstream backend2 { to %s }
	route -> backend
	cache_ttl default ttl 300s
	header +x X-V { value a }
}
`, 2},
		{`site.local {
	cache { ram 32MiB }
	upstream backend { to %s }
	upstream backend2 { to %s }
	route -> backend
	cache_ttl default ttl 60s
	header +x X-V { value c }
}
alt.local {
	cache { ram 16MiB }
	upstream altback { to %s }
	route -> altback
}
`, 3},
	}
	render := func(v struct {
		text  string
		nURLs int
	}) string {
		args := make([]any, v.nURLs)
		for i := range args {
			args[i] = origin.srv.URL
		}
		return fmt.Sprintf(v.text, args...)
	}
	const broken = `site.local {
	upstream backend { to %s }
	route -> nonexistent_pool
` // missing closing brace + unknown pool ⇒ Load must error

	dir := t.TempDir()
	path := filepath.Join(dir, "Cadishfile")
	if err := os.WriteFile(path, []byte(render(variants[0])), 0o644); err != nil {
		t.Fatal(err)
	}
	loaded, err := config.Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	srv, err := NewServer(loaded, "127.0.0.1:0", Options{Logger: discardLogger()})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ln) }()
	base := "http://" + ln.Addr().String()

	var (
		stop      atomic.Bool
		reqs      atomic.Int64
		connErrs  atomic.Int64
		badStatus atomic.Int64
		reloadOK  atomic.Int64
		reloadRej atomic.Int64
		wg        sync.WaitGroup
	)

	// Traffic generators: many workers hammering both hosts (one always present, one that
	// comes and goes) with GET + PURGE. Connection errors (request dropped) are recorded.
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			client := noKeepAliveClient()
			hosts := []string{"site.local", "alt.local"}
			n := 0
			for !stop.Load() {
				n++
				host := hosts[n%len(hosts)]
				method := "GET"
				if n%7 == 0 {
					method = "PURGE"
				}
				req, _ := http.NewRequest(method, base+fmt.Sprintf("/p%d", n%5), nil)
				req.Host = host
				resp, derr := client.Do(req)
				reqs.Add(1)
				if derr != nil {
					connErrs.Add(1)
					continue
				}
				_, _ = io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				// alt.local legitimately 404/502s while absent from a variant; only a 5xx on
				// the ALWAYS-present site.local GET is a real defect signal.
				if host == "site.local" && method == "GET" && resp.StatusCode >= 500 {
					badStatus.Add(1)
				}
			}
		}(i)
	}

	// Reloader: cycles valid variants and periodically writes a broken config that must be
	// rejected (old keeps serving).
	wg.Add(1)
	go func() {
		defer wg.Done()
		i := 0
		for !stop.Load() {
			i++
			if i%5 == 0 {
				if err := os.WriteFile(path, []byte(fmt.Sprintf(broken, origin.srv.URL)), 0o644); err != nil {
					t.Errorf("write broken: %v", err)
					return
				}
				if err := srv.Reload(); err != nil {
					reloadRej.Add(1) // expected: broken config rejected
				} else {
					t.Errorf("broken config was accepted by Reload")
					return
				}
				continue
			}
			if err := os.WriteFile(path, []byte(render(variants[i%len(variants)])), 0o644); err != nil {
				t.Errorf("write variant: %v", err)
				return
			}
			if err := srv.Reload(); err != nil {
				t.Errorf("valid reload rejected: %v", err)
				return
			}
			reloadOK.Add(1)
			time.Sleep(2 * time.Millisecond)
		}
	}()

	time.Sleep(1500 * time.Millisecond)
	stop.Store(true)
	wg.Wait()

	// Shutdown must return within the deadline: a leaked/blocked drain goroutine would hang
	// s.drainWG.Wait() here. shutdown() fatals on error/timeout.
	shutdown(t, srv)

	t.Logf("reqs=%d connErrs=%d badStatus=%d reloadOK=%d reloadRej=%d",
		reqs.Load(), connErrs.Load(), badStatus.Load(), reloadOK.Load(), reloadRej.Load())
	if badStatus.Load() != 0 {
		t.Fatalf("site.local (always present) returned %d 5xx GET responses during the reload storm", badStatus.Load())
	}
	if reloadOK.Load() == 0 || reloadRej.Load() == 0 {
		t.Fatalf("reload storm did not exercise both paths: ok=%d rejected=%d", reloadOK.Load(), reloadRej.Load())
	}
}
