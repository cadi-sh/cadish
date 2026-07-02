package edgeir

import (
	"encoding/json"
	"strings"
	"testing"
)

// CAD-3: the `respond`/`redirect` `{ header … }` block projects into the additive
// Respond.Headers / Redirect.Headers IR fields (literal ops only — the compiler
// rejects templates and delivery-phase specials), and a block-less rule omits the
// field entirely so its serialized IR is byte-identical to the pre-block contract.
func TestProjectShortCircuitHeaders(t *testing.T) {
	src := `example.com {
    upstream b { to http://x:80 }
    respond /maintenance 503 "Down" {
        header Retry-After 120
    }
    @lang cookie lang es
    redirect @lang 302 https://es.example.com{uri} no_store {
        header X-Redirect-By cadish
        header +Link "</a>; rel=one"
        header -X-Debug
    }
    respond /health 200 "OK"
    cache_ttl default ttl 1m
}`
	p := compile(t, src)
	ir, _, err := Project(p)
	if err != nil {
		t.Fatalf("Project: %v", err)
	}

	if len(ir.Recv.Respond) != 2 {
		t.Fatalf("respond rules = %d, want 2", len(ir.Recv.Respond))
	}
	syn := ir.Recv.Respond[0]
	if len(syn.Headers) != 1 || syn.Headers[0] != (HeaderOp{Op: "set", Name: "Retry-After", Value: "120"}) {
		t.Errorf("respond headers = %+v, want the single set op", syn.Headers)
	}
	if ir.Recv.Respond[1].Headers != nil {
		t.Errorf("block-less respond must project nil Headers, got %+v", ir.Recv.Respond[1].Headers)
	}

	if len(ir.Recv.Redirect) != 1 {
		t.Fatalf("redirect rules = %d, want 1", len(ir.Recv.Redirect))
	}
	rdr := ir.Recv.Redirect[0]
	if !rdr.NoStore {
		t.Error("redirect must keep NoStore alongside Headers")
	}
	want := []HeaderOp{
		{Op: "set", Name: "X-Redirect-By", Value: "cadish"},
		{Op: "append", Name: "Link", Value: "</a>; rel=one"},
		{Op: "remove", Name: "X-Debug"},
	}
	if len(rdr.Headers) != len(want) {
		t.Fatalf("redirect headers = %+v, want %+v", rdr.Headers, want)
	}
	for i := range want {
		if rdr.Headers[i] != want[i] {
			t.Errorf("redirect op[%d] = %+v, want %+v", i, rdr.Headers[i], want[i])
		}
	}

	// omitempty: the block-less rules must not serialize a `headers` key at all
	// (additive-field discipline — a pre-CAD-3 IR consumer sees identical bytes).
	blob, err := json.Marshal(ir.Recv.Respond[1])
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(blob), "headers") {
		t.Errorf("block-less respond serializes a headers key: %s", blob)
	}
}
