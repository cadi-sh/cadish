package cluster

import (
	"strings"
	"testing"

	"github.com/cadi-sh/cadish/internal/cadishfile"
)

// parseClusterBlock parses a `cluster { … }` membership block from source, returning the
// Config. It fails the test on a parse error (the caller tests the error path via
// parseClusterBlockErr).
func parseClusterBlock(t *testing.T, src string) Config {
	t.Helper()
	f, err := cadishfile.Parse("test.cadish", []byte(src))
	if err != nil {
		t.Fatalf("cadishfile.Parse: %v", err)
	}
	d := findClusterDirective(t, f)
	cfg, err := Parse(d)
	if err != nil {
		t.Fatalf("cluster.Parse: %v", err)
	}
	return cfg
}

func parseClusterBlockErr(t *testing.T, src string) error {
	t.Helper()
	f, err := cadishfile.Parse("test.cadish", []byte(src))
	if err != nil {
		t.Fatalf("cadishfile.Parse: %v", err)
	}
	_, err = Parse(findClusterDirective(t, f))
	return err
}

func findClusterDirective(t *testing.T, f *cadishfile.File) *cadishfile.Directive {
	t.Helper()
	for _, site := range f.Sites {
		for _, n := range site.Body {
			if d, ok := n.(*cadishfile.Directive); ok && d.Name == "cluster" {
				return d
			}
		}
	}
	t.Fatal("no cluster directive found")
	return nil
}

func siteWrap(block string) string {
	return "example.com {\n\tupstream b { to http://o:80 }\n\t" + block + "\n}\n"
}

// TestParse_Listen covers parsing the dedicated peer-listener address (CAD-43).
func TestParse_Listen(t *testing.T) {
	cfg := parseClusterBlock(t, siteWrap(`cluster {
		self   http://10.0.0.1:6081
		peers  http://10.0.0.1:6081 http://10.0.0.2:6081
		listen 10.0.0.1:6081
		region gra
	}`))
	if cfg.Listen != "10.0.0.1:6081" {
		t.Fatalf("Listen = %q, want 10.0.0.1:6081", cfg.Listen)
	}
}

func TestParse_Listen_BareColonPort(t *testing.T) {
	cfg := parseClusterBlock(t, siteWrap(`cluster {
		self   http://10.0.0.1:6081
		peers  http://10.0.0.1:6081 http://10.0.0.2:6081
		listen :6081
		region gra
	}`))
	if cfg.Listen != ":6081" {
		t.Fatalf("Listen = %q, want :6081", cfg.Listen)
	}
}

func TestParse_Listen_Errors(t *testing.T) {
	cases := map[string]string{
		"no port":       `listen 10.0.0.1`,
		"non-numeric":   `listen 10.0.0.1:http`,
		"out of range":  `listen 10.0.0.1:99999`,
		"too many args": `listen 10.0.0.1:6081 10.0.0.2:6081`,
	}
	for name, line := range cases {
		t.Run(name, func(t *testing.T) {
			err := parseClusterBlockErr(t, siteWrap(`cluster {
		self   http://10.0.0.1:6081
		peers  http://10.0.0.1:6081 http://10.0.0.2:6081
		`+line+`
		region gra
	}`))
			if err == nil {
				t.Fatalf("expected a parse error for %q", line)
			}
			if !strings.Contains(err.Error(), "listen") {
				t.Errorf("error %q should mention listen", err)
			}
		})
	}
}

// TestValidatePeerReachable is the check↔run shared reachability logic (CAD-43).
func TestValidatePeerReachable(t *testing.T) {
	const (
		httpPort  = 80
		httpsPort = 443
	)
	cases := []struct {
		name      string
		self      string
		listen    string
		tls       bool
		wantErr   bool
		errSubstr string
	}{
		{
			name: "k8s plain self on data port",
			self: "http://10.0.0.1:80", tls: false, wantErr: false,
		},
		{
			name: "plain self with default http port (no explicit port)",
			self: "http://10.0.0.1", tls: false, wantErr: false,
		},
		{
			name: "standalone TLS, self on peer port, NO listen -> trap",
			self: "http://10.0.0.1:6081", tls: true, wantErr: true,
			errSubstr: "terminates TLS",
		},
		{
			name: "standalone TLS, self on peer port, WITH listen -> ok",
			self: "http://10.0.0.1:6081", listen: "10.0.0.1:6081", tls: true, wantErr: false,
		},
		{
			name: "plain, self on peer port, NO listen -> unreachable",
			self: "http://10.0.0.1:6081", tls: false, wantErr: true,
			errSubstr: "served by no listener",
		},
		{
			name: "plain, self on peer port, WITH listen -> ok",
			self: "http://10.0.0.1:6081", listen: "10.0.0.1:6081", tls: false, wantErr: false,
		},
		{
			name: "TLS, self on https data port -> unreachable (cert/IP)",
			self: "https://10.0.0.1:443", tls: true, wantErr: true,
			errSubstr: "terminates TLS",
		},
		{
			name: "listen collides with data http port",
			self: "http://10.0.0.1:80", listen: "10.0.0.1:80", tls: false, wantErr: true,
			errSubstr: "collides",
		},
		{
			name: "listen collides with https data port under TLS",
			self: "http://10.0.0.1:6081", listen: "10.0.0.1:443", tls: true, wantErr: true,
			errSubstr: "collides",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Config{Self: tc.self, Listen: tc.listen}
			err := cfg.ValidatePeerReachable(httpPort, httpsPort, tc.tls)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ValidatePeerReachable err=%v, wantErr=%v", err, tc.wantErr)
			}
			if tc.wantErr && tc.errSubstr != "" && !strings.Contains(err.Error(), tc.errSubstr) {
				t.Errorf("error %q should contain %q", err, tc.errSubstr)
			}
		})
	}
}
