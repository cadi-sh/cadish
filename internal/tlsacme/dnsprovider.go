package tlsacme

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// DNSProvider presents and removes the ACME DNS-01 challenge TXT record for a
// fully-qualified challenge name (e.g. "_acme-challenge.example.com"). It is the
// seam a DNS-01 issuer uses to prove control of a domain WITHOUT an inbound HTTP
// connection — the only ACME challenge type that can obtain a true wildcard
// (`*.example.com`) certificate (HTTP-01 / TLS-ALPN-01 validate one concrete
// hostname each, so they can never authorize a wildcard). The default
// implementation talks to the Cloudflare v4 API; the interface keeps additional
// providers pluggable and lets tests inject a fake in place of the live API.
//
// Present/CleanUp are given the RESOLVED TXT value (the base64url SHA-256 of the
// key authorization) — computing it needs the ACME account key, so it belongs to
// the issuer, not the provider. The provider only writes and removes the record.
type DNSProvider interface {
	// Present creates a TXT record named fqdn carrying value.
	Present(ctx context.Context, fqdn, value string) error
	// CleanUp removes the TXT record named fqdn carrying value. It is best-effort
	// (a leftover challenge record is harmless) but should succeed after issuance.
	CleanUp(ctx context.Context, fqdn, value string) error
}

// newDNSProvider builds the DNSProvider named by provider, authenticating with
// token. It FAILS CLOSED: an unknown provider or an empty token is an error, so a
// misconfigured `tls { … dns_provider … }` aborts `cadish run` at startup rather
// than silently never issuing. The only provider today is "cloudflare".
//
// token arrives already env-expanded (config.loadFromSource runs SubstituteEnv), so
// `dns_provider cloudflare {$CF_API_TOKEN}` with an UNSET variable yields the empty
// string here and is rejected — the secret is never baked into the config text.
func newDNSProvider(provider, token string) (DNSProvider, error) {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "":
		return nil, fmt.Errorf("tlsacme: dns_provider needs a provider name (e.g. `dns_provider cloudflare {$CF_API_TOKEN}`)")
	case "cloudflare":
		if strings.TrimSpace(token) == "" {
			return nil, fmt.Errorf("tlsacme: dns_provider cloudflare needs an API token — set one via `dns_provider cloudflare {$CF_API_TOKEN}` (the Cloudflare token needs the Zone:DNS:Edit permission)")
		}
		return newCloudflareProvider(token), nil
	default:
		return nil, fmt.Errorf("tlsacme: unknown dns_provider %q (supported: cloudflare)", provider)
	}
}

// cloudflareAPIBase is the Cloudflare v4 API root. It is overridden per-instance in
// tests (baseURL) to point at a mock server — the real endpoint is never hit in tests.
const cloudflareAPIBase = "https://api.cloudflare.com/client/v4"

// cloudflareProvider presents DNS-01 challenge records via the Cloudflare v4 REST
// API using a scoped API token (Bearer auth). It is a minimal, stdlib-only client
// (no third-party Cloudflare/lego dependency — D11 minimal-dependency discipline):
// it resolves the managed zone for a challenge name, upserts the `_acme-challenge`
// TXT record, and deletes it on cleanup.
type cloudflareProvider struct {
	token   string
	baseURL string // Cloudflare API root; overridable for tests
	client  *http.Client
}

func newCloudflareProvider(token string) *cloudflareProvider {
	return &cloudflareProvider{
		token:   token,
		baseURL: cloudflareAPIBase,
		// A bounded client: a hung Cloudflare API call must not stall issuance forever.
		client: &http.Client{Timeout: 30 * time.Second},
	}
}

// cfEnvelope is the common Cloudflare v4 response envelope. Cloudflare signals API
// errors with HTTP 200 AND success:false, so both the status code and this flag are
// checked (see do).
type cfEnvelope struct {
	Success bool `json:"success"`
	Errors  []struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"errors"`
	Result json.RawMessage `json:"result"`
}

// Present creates the DNS-01 TXT record. A fresh record is created every time (ACME
// may present several values for the same name — e.g. apex + wildcard of one order —
// so we never overwrite; CleanUp removes by exact name+value).
func (p *cloudflareProvider) Present(ctx context.Context, fqdn, value string) error {
	zoneID, err := p.zoneID(ctx, fqdn)
	if err != nil {
		return err
	}
	body := map[string]any{
		"type":    "TXT",
		"name":    strings.TrimSuffix(fqdn, "."),
		"content": value,
		"ttl":     120, // short: the record lives only for the challenge window
	}
	var res cfEnvelope
	if err := p.do(ctx, http.MethodPost, "/zones/"+zoneID+"/dns_records", body, &res); err != nil {
		return fmt.Errorf("tlsacme: cloudflare create TXT %q: %w", fqdn, err)
	}
	return nil
}

// CleanUp removes every TXT record matching fqdn AND value exactly. Matching on both
// name and content means concurrent challenges for the same name (apex + wildcard)
// clean up independently and a leftover from a prior order is left alone.
func (p *cloudflareProvider) CleanUp(ctx context.Context, fqdn, value string) error {
	zoneID, err := p.zoneID(ctx, fqdn)
	if err != nil {
		return err
	}
	name := strings.TrimSuffix(fqdn, ".")
	q := url.Values{}
	q.Set("type", "TXT")
	q.Set("name", name)
	q.Set("content", value)
	var list cfEnvelope
	if err := p.do(ctx, http.MethodGet, "/zones/"+zoneID+"/dns_records?"+q.Encode(), nil, &list); err != nil {
		return fmt.Errorf("tlsacme: cloudflare list TXT %q: %w", fqdn, err)
	}
	var recs []struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(list.Result, &recs); err != nil {
		return fmt.Errorf("tlsacme: cloudflare list TXT %q: bad result: %w", fqdn, err)
	}
	for _, r := range recs {
		var del cfEnvelope
		if err := p.do(ctx, http.MethodDelete, "/zones/"+zoneID+"/dns_records/"+url.PathEscape(r.ID), nil, &del); err != nil {
			return fmt.Errorf("tlsacme: cloudflare delete TXT %q (record %s): %w", fqdn, r.ID, err)
		}
	}
	return nil
}

// zoneID resolves the Cloudflare zone that owns fqdn. The challenge name
// (`_acme-challenge.a.example.com`) is more specific than the zone (`example.com`),
// so we walk the parent suffixes and return the FIRST (longest, most-specific) one
// Cloudflare reports as a managed zone. This handles apex, subdomain, and wildcard
// challenge names alike.
func (p *cloudflareProvider) zoneID(ctx context.Context, fqdn string) (string, error) {
	name := strings.TrimSuffix(fqdn, ".")
	labels := strings.Split(name, ".")
	// Walk up from the most specific suffix; a two-label suffix ("example.com") is
	// the shortest a public zone can be, so stop before the bare TLD.
	for i := 0; i+1 < len(labels); i++ {
		candidate := strings.Join(labels[i:], ".")
		q := url.Values{}
		q.Set("name", candidate)
		var res cfEnvelope
		if err := p.do(ctx, http.MethodGet, "/zones?"+q.Encode(), nil, &res); err != nil {
			return "", err
		}
		var zones []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		}
		if err := json.Unmarshal(res.Result, &zones); err != nil {
			return "", fmt.Errorf("tlsacme: cloudflare zone lookup %q: bad result: %w", candidate, err)
		}
		if len(zones) > 0 {
			return zones[0].ID, nil
		}
	}
	return "", fmt.Errorf("tlsacme: cloudflare: no managed zone found for %q (does the API token cover this zone, with Zone:DNS:Edit?)", fqdn)
}

// do issues one Cloudflare API request and decodes the envelope into out. It treats
// BOTH a non-2xx status and a success:false envelope as an error (Cloudflare reports
// API-level failures with a 200 + success:false), surfacing the Cloudflare error
// messages so a bad token / permission shows up clearly.
func (p *cloudflareProvider) do(ctx context.Context, method, path string, body any, out *cfEnvelope) error {
	var reqBody io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reqBody = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, p.baseURL+path, reqBody)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+p.token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("cloudflare API %s: HTTP %d: unparseable response", path, resp.StatusCode)
	}
	if !out.Success || resp.StatusCode >= 300 {
		return fmt.Errorf("cloudflare API %s: HTTP %d: %s", path, resp.StatusCode, cfErrs(out))
	}
	return nil
}

// cfErrs renders the Cloudflare error array for an error message.
func cfErrs(env *cfEnvelope) string {
	if len(env.Errors) == 0 {
		return "unknown error (no detail)"
	}
	parts := make([]string, 0, len(env.Errors))
	for _, e := range env.Errors {
		parts = append(parts, fmt.Sprintf("%d %s", e.Code, e.Message))
	}
	return strings.Join(parts, "; ")
}

var _ DNSProvider = (*cloudflareProvider)(nil)
