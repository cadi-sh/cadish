package cli

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/cadi-sh/cadish/internal/config"
	"github.com/cadi-sh/cadish/internal/server"
)

// TestCheckRunParity_ClusterReachability is the CAD-43 check↔run parity guard: for the
// cluster peer-listener reachability rule, `cadish check` (which assumes the DEFAULT
// -addr/-https-addr) and `cadish run` (server.NewServer with those same default flags)
// must return the SAME verdict. Both feed the same default ports into the SAME shared
// logic (cluster.Config.ValidatePeerReachable); this test locks that agreement so a
// future edit to one side that drifts from the other fails loudly.
func TestCheckRunParity_ClusterReachability(t *testing.T) {
	cases := []struct {
		name    string
		src     string
		wantErr bool // both check and run must reject
	}{
		{
			name: "standalone_tls_no_listen_trap",
			src: `example.com {
    tls { acme ops@example.com }
    upstream b { to http://127.0.0.1:9000 }
    cache { ram 8MiB }
    trust_proxy 10.0.0.0/8
    cluster {
        self   http://10.0.0.1:6081
        peers  http://10.0.0.1:6081 http://10.0.0.2:6081
        region gra
    }
}`,
			wantErr: true,
		},
		{
			name: "standalone_tls_with_listen_ok",
			src: `example.com {
    tls { acme ops@example.com }
    upstream b { to http://127.0.0.1:9000 }
    cache { ram 8MiB }
    trust_proxy 10.0.0.0/8
    cluster {
        self   http://10.0.0.1:6081
        peers  http://10.0.0.1:6081 http://10.0.0.2:6081
        listen 10.0.0.1:6081
        region gra
    }
}`,
			wantErr: false,
		},
		{
			name: "plain_k8s_self_on_data_port_ok",
			src: `example.com {
    tls off
    upstream b { to http://127.0.0.1:9000 }
    cache { ram 8MiB }
    trust_proxy 10.0.0.0/8
    cluster {
        self   http://10.0.0.1:80
        peers  http://10.0.0.1:80 http://10.0.0.2:80
        region gra
    }
}`,
			wantErr: false,
		},
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeNamedCadishfile(t, "c.cadish", tc.src)

			// config.Load must always succeed — reachability is a server-start check, not a
			// config-build one, so a divergence here would be a different bug.
			cfg, loadErr := config.Load(path)
			if loadErr != nil {
				t.Fatalf("config.Load unexpectedly failed: %v", loadErr)
			}

			// RUN side: NewServer with the DEFAULT data-plane flags (matching `cadish run`).
			srv, runErr := server.NewServer(cfg, ":80", server.Options{Logger: logger, HTTPSAddr: ":443"})
			if runErr == nil && srv != nil {
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				_ = srv.Shutdown(ctx)
				cancel()
			}
			if (runErr != nil) != tc.wantErr {
				t.Fatalf("NewServer err=%v, wantErr=%v", runErr, tc.wantErr)
			}

			// CHECK side.
			var out, errOut bytes.Buffer
			code := runCheck(path, false, false, &out, &errOut)

			if tc.wantErr && code == 0 {
				t.Fatalf("DIVERGENCE: `cadish run` (NewServer) rejected the config but `check` passed.\nrun err: %v\ncheck out:\n%s", runErr, out.String())
			}
			if !tc.wantErr && code != 0 {
				t.Fatalf("DIVERGENCE: `cadish run` accepted the config but `check` failed (exit %d).\ncheck out:\n%s\ncheck err:\n%s", code, out.String(), errOut.String())
			}
		})
	}
}
