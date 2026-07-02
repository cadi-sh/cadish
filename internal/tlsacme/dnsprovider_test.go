package tlsacme

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// cfMock is a minimal fake Cloudflare v4 API for exercising cloudflareProvider without
// touching the real API. It records the requests it received and answers zone lookups,
// TXT creation, TXT listing, and deletion.
type cfMock struct {
	t          *testing.T
	zone       string           // the managed zone name it will admit (e.g. "example.com")
	zoneID     string           // the id returned for that zone
	records    map[string]cfRec // recordID -> record
	nextID     int              // id allocator
	authHeader string           // last seen Authorization header
	created    []cfRec          // TXT records created (in order)
	deleted    []string         // record ids deleted (in order)
	zoneLookup []string         // zone names queried (in order)
}

type cfRec struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Content string `json:"content"`
	Type    string `json:"type"`
}

func newCFMock(t *testing.T, zone, zoneID string) *cfMock {
	return &cfMock{t: t, zone: zone, zoneID: zoneID, records: map[string]cfRec{}}
}

func (m *cfMock) ok(w http.ResponseWriter, result any) {
	w.Header().Set("Content-Type", "application/json")
	body := map[string]any{"success": true, "errors": []any{}, "result": result}
	_ = json.NewEncoder(w).Encode(body)
}

func (m *cfMock) fail(w http.ResponseWriter, status, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	body := map[string]any{
		"success": false,
		"errors":  []map[string]any{{"code": code, "message": msg}},
		"result":  nil,
	}
	_ = json.NewEncoder(w).Encode(body)
}

func (m *cfMock) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.authHeader = r.Header.Get("Authorization")
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/zones":
		name := r.URL.Query().Get("name")
		m.zoneLookup = append(m.zoneLookup, name)
		if name == m.zone {
			m.ok(w, []map[string]any{{"id": m.zoneID, "name": m.zone}})
			return
		}
		m.ok(w, []map[string]any{}) // no zone match at this suffix
	case r.Method == http.MethodPost && r.URL.Path == "/zones/"+m.zoneID+"/dns_records":
		var rec cfRec
		if err := json.NewDecoder(r.Body).Decode(&rec); err != nil {
			m.fail(w, 400, 1004, "bad body")
			return
		}
		m.nextID++
		rec.ID = "rec" + itoa(m.nextID)
		m.records[rec.ID] = rec
		m.created = append(m.created, rec)
		m.ok(w, map[string]any{"id": rec.ID})
	case r.Method == http.MethodGet && r.URL.Path == "/zones/"+m.zoneID+"/dns_records":
		q := r.URL.Query()
		var out []cfRec
		for _, rec := range m.records {
			if rec.Name == q.Get("name") && rec.Content == q.Get("content") {
				out = append(out, rec)
			}
		}
		m.ok(w, out)
	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/zones/"+m.zoneID+"/dns_records/"):
		id := strings.TrimPrefix(r.URL.Path, "/zones/"+m.zoneID+"/dns_records/")
		delete(m.records, id)
		m.deleted = append(m.deleted, id)
		m.ok(w, map[string]any{"id": id})
	default:
		m.t.Errorf("unexpected request %s %s", r.Method, r.URL.String())
		m.fail(w, 404, 7000, "no route")
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func newTestProvider(srv *httptest.Server, token string) *cloudflareProvider {
	return &cloudflareProvider{token: token, baseURL: srv.URL, client: srv.Client()}
}

// Present must resolve the zone and POST a correct TXT record with Bearer auth.
func TestCloudflareProviderPresent(t *testing.T) {
	mock := newCFMock(t, "example.com", "zoneABC")
	srv := httptest.NewServer(mock)
	defer srv.Close()
	p := newTestProvider(srv, "tok-123")

	if err := p.Present(context.Background(), "_acme-challenge.example.com", "VALUE1"); err != nil {
		t.Fatalf("Present: %v", err)
	}
	if mock.authHeader != "Bearer tok-123" {
		t.Fatalf("auth header = %q, want Bearer tok-123", mock.authHeader)
	}
	if len(mock.created) != 1 {
		t.Fatalf("created %d records, want 1", len(mock.created))
	}
	got := mock.created[0]
	if got.Type != "TXT" || got.Name != "_acme-challenge.example.com" || got.Content != "VALUE1" {
		t.Fatalf("created record = %+v, want TXT _acme-challenge.example.com=VALUE1", got)
	}
}

// CleanUp must find the exact name+value TXT record and DELETE it.
func TestCloudflareProviderCleanUp(t *testing.T) {
	mock := newCFMock(t, "example.com", "zoneABC")
	srv := httptest.NewServer(mock)
	defer srv.Close()
	p := newTestProvider(srv, "tok")

	fqdn := "_acme-challenge.example.com"
	if err := p.Present(context.Background(), fqdn, "V"); err != nil {
		t.Fatalf("Present: %v", err)
	}
	// A different value must NOT be removed by a cleanup for "V".
	if err := p.Present(context.Background(), fqdn, "OTHER"); err != nil {
		t.Fatalf("Present other: %v", err)
	}
	if err := p.CleanUp(context.Background(), fqdn, "V"); err != nil {
		t.Fatalf("CleanUp: %v", err)
	}
	if len(mock.deleted) != 1 {
		t.Fatalf("deleted %d records, want 1 (only the V record)", len(mock.deleted))
	}
	// The OTHER record must survive.
	var survivors int
	for _, r := range mock.records {
		if r.Content == "OTHER" {
			survivors++
		}
	}
	if survivors != 1 {
		t.Fatalf("OTHER record survivors = %d, want 1", survivors)
	}
}

// A subdomain challenge name must resolve to the parent zone (walk up the labels).
func TestCloudflareProviderZoneResolution(t *testing.T) {
	mock := newCFMock(t, "example.com", "zoneABC")
	srv := httptest.NewServer(mock)
	defer srv.Close()
	p := newTestProvider(srv, "tok")

	if err := p.Present(context.Background(), "_acme-challenge.a.b.example.com", "V"); err != nil {
		t.Fatalf("Present: %v", err)
	}
	// It should have queried more specific suffixes before finding example.com.
	if len(mock.zoneLookup) == 0 || mock.zoneLookup[len(mock.zoneLookup)-1] != "example.com" {
		t.Fatalf("zone lookups = %v, want to end at example.com", mock.zoneLookup)
	}
	if len(mock.created) != 1 || mock.created[0].Name != "_acme-challenge.a.b.example.com" {
		t.Fatalf("created = %+v, want the full challenge name", mock.created)
	}
}

// A Cloudflare API error (success:false) must surface as an error, not be swallowed.
func TestCloudflareProviderAPIError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// Zone lookup ok, but record creation fails.
		if r.URL.Path == "/zones" {
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": []map[string]any{{"id": "z", "name": "example.com"}}})
			return
		}
		w.WriteHeader(403)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": false,
			"errors":  []map[string]any{{"code": 10000, "message": "Authentication error"}},
		})
	}))
	defer srv.Close()
	p := newTestProvider(srv, "bad")
	err := p.Present(context.Background(), "_acme-challenge.example.com", "V")
	if err == nil {
		t.Fatal("Present: want error on API failure, got nil")
	}
	if !strings.Contains(err.Error(), "Authentication error") {
		t.Fatalf("error %q should surface the Cloudflare message", err)
	}
}

// No managed zone found for the name is an error (misconfigured token / wrong account).
func TestCloudflareProviderNoZone(t *testing.T) {
	mock := newCFMock(t, "other.com", "z") // admits a DIFFERENT zone
	srv := httptest.NewServer(mock)
	defer srv.Close()
	p := newTestProvider(srv, "tok")
	if err := p.Present(context.Background(), "_acme-challenge.example.com", "V"); err == nil {
		t.Fatal("Present: want error when no zone matches, got nil")
	}
}

// newDNSProvider is fail-closed: unknown provider and empty token are errors; a valid
// cloudflare provider builds.
func TestNewDNSProvider(t *testing.T) {
	if _, err := newDNSProvider("route53", "tok"); err == nil {
		t.Fatal("unknown provider: want error")
	}
	if _, err := newDNSProvider("cloudflare", ""); err == nil {
		t.Fatal("empty token: want error")
	}
	if _, err := newDNSProvider("cloudflare", "   "); err == nil {
		t.Fatal("blank token: want error")
	}
	if _, err := newDNSProvider("", "tok"); err == nil {
		t.Fatal("empty provider: want error")
	}
	p, err := newDNSProvider("Cloudflare", "tok") // case-insensitive
	if err != nil || p == nil {
		t.Fatalf("valid cloudflare: err=%v provider=%v", err, p)
	}
}
