package conformance

// Go↔JS SHA-256 parity — the top edge cache-key drift guard.
//
// The edge runtime (edge/runtime/interpreter.js sha256Hex) hand-rolls a SYNCHRONOUS
// SHA-256: WebCrypto's crypto.subtle.digest is async-only and the worker's decide()
// must stay synchronous. That reimplementation is the single riskiest spot for a silent
// Go↔JS cache-key divergence, because every committed conformance fixture hashes only
// SHORT keys — so a padding, message-block-boundary, or 64-bit-length bug would never
// show up there and would only manifest on LONG cache keys in production (two runtimes
// hashing the same key to different digests → split cache, cross-runtime misses).
//
// This test closes that gap: it hashes strings whose BYTE lengths straddle every
// SHA-256 boundary (0, 1, 54..57, 63..65, 127/128 — the 56-byte single-block-pad and
// 64-byte block edges), long inputs (1000/10000), multi-byte UTF-8 content, and ~50
// deterministically-seeded random strings, through the SAME sha256Hex the worker runs,
// and asserts each digest is byte-for-byte identical to Go's crypto/sha256 over the
// identical UTF-8 bytes. Same inputs every run ⇒ never flaky. Skips when node is absent
// (hard-fails under CI=true, via nodeOrSkip — parity_gen_test.go).

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// utf8RunePool is a mix of 1-, 2-, 3-, and 4-byte UTF-8 runes, so random strings drawn
// from it exercise the TextEncoder(JS) == []byte(Go) encoding path — not just ASCII.
var utf8RunePool = []rune{
	'a', 'Z', '0', '9', ' ', '/', '%', '=', ';', '\n', '\t', '"', '\\', 0x00, 0x7f,
	'é', 'ü', 'ñ', 'ç', 'Ω', 'λ', 'Я', 'א', '€', '£', '§', // 2-byte
	'日', '本', '語', '中', '文', '한', '글', '☃', '✓', '➜', // 3-byte
	'𝔘', '𝕏', '😀', '🚀', '🔥', '🧪', '🌍', // 4-byte (astral)
}

// asciiOfByteLen returns an ASCII string of EXACTLY n bytes (a rolling a..z pattern), so
// the padding/block-boundary cases hit precise SHA-256 message lengths.
func asciiOfByteLen(n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte('a' + (i % 26))
	}
	return string(b)
}

// randUTF8 builds a deterministic random valid-UTF-8 string of runeCount runes drawn
// from utf8RunePool (mixed 1..4-byte), so both engines encode identical bytes.
func randUTF8(rng *rand.Rand, runeCount int) string {
	rs := make([]rune, runeCount)
	for i := range rs {
		rs[i] = utf8RunePool[rng.Intn(len(utf8RunePool))]
	}
	return string(rs)
}

// TestEdgeSHA256Parity hashes boundary-straddling + long + multi-byte + random strings
// through the JS hand-rolled sha256Hex and asserts each digest equals Go's crypto/sha256
// byte-for-byte. This is the drift guard for the padding/block-length code that short
// fixtures cannot exercise.
func TestEdgeSHA256Parity(t *testing.T) {
	node := nodeOrSkip(t) // skip locally without node; t.Fatal under CI=true

	// --- build the input corpus ---
	var inputs []string

	// (1) exact-byte-length ASCII cases straddling every SHA-256 boundary.
	for _, n := range []int{0, 1, 54, 55, 56, 57, 63, 64, 65, 100, 127, 128, 1000, 10000} {
		inputs = append(inputs, asciiOfByteLen(n))
	}

	// (2) explicit multi-byte UTF-8 cases (encoding-path parity, incl. astral + a NUL),
	// plus one long (~400-rune) multi-byte string so the block loop runs over non-ASCII.
	inputs = append(inputs,
		"café",
		"ünïcode—日本語",
		"𝔘astral𝕏",
		"emoji 😀🚀🔥 mix",
		"mixed a\x00b\tc\n日\U0001F600z",
	)
	{
		b := make([]rune, 400)
		for i := range b {
			b[i] = utf8RunePool[i%len(utf8RunePool)]
		}
		inputs = append(inputs, string(b))
	}

	// (3) ~50 deterministically-seeded random strings (mixed length + content).
	rng := rand.New(rand.NewSource(0x5341_2D32_3536)) // "SHA-256"-ish fixed seed
	for i := 0; i < 50; i++ {
		if rng.Intn(2) == 0 {
			inputs = append(inputs, asciiOfByteLen(rng.Intn(2100)))
		} else {
			inputs = append(inputs, randUTF8(rng, rng.Intn(700)))
		}
	}

	// --- Go golden: crypto/sha256 over the identical UTF-8 bytes ---
	want := make([]string, len(inputs))
	for i, s := range inputs {
		sum := sha256.Sum256([]byte(s))
		want[i] = hex.EncodeToString(sum[:])
	}

	// --- JS side: sha256Hex via the driver, one node process ---
	data, err := json.Marshal(inputs)
	if err != nil {
		t.Fatalf("marshal inputs: %v", err)
	}
	tmp := filepath.Join(t.TempDir(), "inputs.json")
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(node, "sha256_driver.mjs", tmp)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("sha256_driver.mjs failed: %v\noutput: %s", err, string(out))
	}
	var got []string
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("driver output not JSON (%v): %s", err, string(out))
	}

	// --- compare byte-for-byte ---
	if len(got) != len(want) {
		t.Fatalf("digest count mismatch: JS returned %d, want %d", len(got), len(want))
	}
	mism := 0
	for i := range want {
		if got[i] != want[i] {
			mism++
			// report the byte length (the boundary that broke), not the raw content.
			t.Errorf("SHA-256 Go≠JS divergence at input %d (byteLen=%d):\n  Go: %s\n  JS: %s",
				i, len([]byte(inputs[i])), want[i], got[i])
		}
	}
	if mism == 0 {
		t.Logf("SHA-256 parity: %d inputs (boundary + long + multi-byte-UTF-8 + 50 random) all byte-identical Go↔JS", len(inputs))
	}
}
