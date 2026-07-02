package vcladapt

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/cadi-sh/cadish/internal/cadishfile"
)

// --- condition extraction ---

// condHasUntranslatableLogic reports whether a return(pass)/route/synth condition uses
// boolean logic the mechanical extractors can't faithfully decompose:
//
//   - `&&` (AND): the extractors emit each recognized atom as an INDEPENDENT, OR-combined
//     rule (cadish `pass`/route matchers are OR-scoped). Decomposing an intersection as a
//     union silently WIDENS the rule — `if (req.url ~ "/admin" && req.method == "POST")
//     return(pass)` would pass every /admin request AND every POST, far more than VCL meant.
//   - `!` / `!~` / `!=` (negation): the positive extractors would emit the INVERTED rule —
//     `if (!req.http.X) return(pass)` becomes `pass header X`, passing exactly the requests
//     the VCL meant to keep cacheable.
//
// Either case is a silent semantic change, so the caller must flag it TODO(adapt) instead
// of guessing. A pure `||` chain of positive atoms stays mechanically mappable (union==union).
func condHasUntranslatableLogic(cond []token) bool {
	for _, t := range cond {
		if t.kind == tPunct {
			switch t.text {
			case "&&", "!", "!~", "!=":
				return true
			}
		}
	}
	return false
}

// re2Reject reports whether pattern fails to compile under RE2 (Go's regexp, which is
// exactly the engine cadish's path_regex/host_regex use). VCL regexes are PCRE; PCRE-only
// constructs (backreferences `\1`, lookaround `(?=…)`/`(?<=…)`, possessive quantifiers)
// are not valid RE2. Emitting such a pattern verbatim as a cadish regex produces output
// `cadish check` rejects (or, worse, a silently different meaning), so the caller TODOs it
// instead. ok=true means RE2 rejects it; reason carries the compile error for the operator.
func re2Reject(pattern string) (reason string, ok bool) {
	if _, err := regexp.Compile(pattern); err != nil {
		return err.Error(), true
	}
	return "", false
}

// containsStr reports whether sl contains x.
func containsStr(sl []string, x string) bool {
	for _, v := range sl {
		if v == x {
			return true
		}
	}
	return false
}

// extractMatches returns the string operands of `target (~|==) "S"` in cond.
func extractMatches(cond []token, target string) []string {
	var out []string
	for i := 0; i+2 < len(cond); i++ {
		if cond[i].kind == tIdent && cond[i].text == target &&
			cond[i+1].kind == tPunct && (cond[i+1].text == "~" || cond[i+1].text == "==") &&
			cond[i+2].kind == tStr {
			out = append(out, cond[i+2].text)
		}
	}
	return out
}

// firstMatch is extractMatches' first result (or "").
func firstMatch(cond []token, target string) string {
	if m := extractMatches(cond, target); len(m) > 0 {
		return m[0]
	}
	return ""
}

// extractEq returns the first `target == "S"` operand.
func extractEq(cond []token, target string) string {
	for i := 0; i+2 < len(cond); i++ {
		if cond[i].kind == tIdent && cond[i].text == target &&
			cond[i+1].kind == tPunct && cond[i+1].text == "==" &&
			cond[i+2].kind == tStr {
			return cond[i+2].text
		}
	}
	return ""
}

// headerRef classifies one `req.http.NAME` reference in a condition.
type headerRef struct {
	name   string
	filter string // the `~ "v"` / `== "v"` value-filter VCL (empty ⇒ a bare presence check)
}

// headerRefs returns the `req.http.NAME` references in cond, distinguishing a bare
// presence check (`req.http.Cookie`) from a value filter (`req.http.Cookie ~ "session="`).
// cadish's `pass header NAME` is a presence matcher only — collapsing a value filter to it
// silently widens the bypass to EVERY request with that header (A2), so the caller must
// TODO the filtered form instead.
func headerRefs(cond []token) []headerRef {
	var out []headerRef
	for i := 0; i < len(cond); i++ {
		t := cond[i]
		if t.kind != tIdent || !strings.HasPrefix(t.text, "req.http.") {
			continue
		}
		ref := headerRef{name: strings.TrimPrefix(t.text, "req.http.")}
		if i+2 < len(cond) && cond[i+1].kind == tPunct && cond[i+2].kind == tStr {
			switch cond[i+1].text {
			case "~", "!~", "==", "!=":
				ref.filter = cond[i+1].text + " " + quote(cond[i+2].text)
			}
		}
		out = append(out, ref)
	}
	return out
}

// statusCodes parses `beresp.status (==|!=) CODE [|| …]` → the codes + whether the
// condition is negated (status not in …). It also recognizes the common range form
// `beresp.status >= 500`, expanding it to the discrete 5xx codes cadish's `status`
// selector takes (it has no `>=` operator); note is a non-empty hint when an expansion
// happened, for an inline comment (A-P1).
func statusCodes(cond []token) (codes []string, neg bool, note string, ok bool) {
	for i := 0; i+2 < len(cond); i++ {
		if cond[i].kind == tIdent && cond[i].text == "beresp.status" && cond[i+1].kind == tPunct && cond[i+2].kind == tNum {
			op := cond[i+1].text
			switch op {
			case "==", "!=":
				codes = append(codes, cond[i+2].text)
				if op == "!=" {
					neg = true
				}
				ok = true
			case ">=":
				// Only the conventional 5xx gate maps cleanly; expand to the codes
				// operators actually emit (500–504). Other thresholds are left TODO.
				if cond[i+2].text == "500" {
					codes = append(codes, "500", "501", "502", "503", "504")
					note = "   # VCL `>= 500` expanded to the common 5xx codes — add/remove codes as needed"
					ok = true
				}
			}
		}
	}
	return codes, neg, note, ok
}

// --- body inspection ---

func bodyReturnsPass(body []stmt) bool {
	for _, s := range body {
		if !s.isIf && isReturn(s.simple, "pass") {
			return true
		}
	}
	return false
}

func hasSynth(body []stmt) bool {
	for _, s := range body {
		if !s.isIf && containsText(s.simple, "synth") {
			return true
		}
	}
	return false
}

// synthOf finds `return(synth(CODE, "MSG"))` in body.
func synthOf(body []stmt) (status int, msg string, ok bool) {
	for _, s := range body {
		if s.isIf {
			continue
		}
		toks := s.simple
		for i := 0; i < len(toks); i++ {
			if toks[i].kind == tIdent && toks[i].text == "synth" {
				// Expect: synth ( CODE , "MSG"
				code, m, found := "", "", false
				for j := i + 1; j < len(toks); j++ {
					if toks[j].kind == tNum && code == "" {
						code = toks[j].text
					} else if toks[j].kind == tStr && code != "" {
						m = toks[j].text
						found = true
						break
					}
				}
				if found {
					if n, err := strconv.Atoi(code); err == nil {
						return n, m, true
					}
				}
			}
		}
	}
	return 0, "", false
}

// backendHint finds `set req.backend_hint = NAME;` → NAME.
func backendHint(body []stmt) string {
	for _, s := range body {
		if s.isIf {
			continue
		}
		t := s.simple
		if len(t) >= 4 && t[0].text == "set" && t[1].text == "req.backend_hint" && t[2].text == "=" {
			return t[3].text
		}
	}
	return ""
}

// ttlOfBody extracts ttl/grace/uncacheable from a body's set statements. expr is
// set when a ttl/grace assignment is a non-literal expression (a vmod call like
// std.duration(…)) that can't be mapped to a literal cadish duration — the caller
// TODOs it rather than emitting a bogus token (A1).
func ttlOfBody(body []stmt) (ttl, grace string, hfm, expr bool) {
	for _, s := range body {
		if s.isIf {
			continue
		}
		t := s.simple
		switch {
		case setTarget(t, "beresp.ttl"):
			if v, ok := assignedDuration(t); ok {
				ttl = v
			} else {
				expr = true
			}
		case setTarget(t, "beresp.grace"):
			if v, ok := assignedDuration(t); ok {
				grace = v
			} else {
				expr = true
			}
		case setTarget(t, "beresp.uncacheable") && strings.EqualFold(assignedValue(t), "true"):
			hfm = true
		}
	}
	return ttl, grace, hfm, expr
}

// topLevelTTL extracts a default ttl/grace from statements NOT inside an if. expr is
// set when a ttl/grace value is a non-literal expression (see ttlOfBody / A1).
func topLevelTTL(stmts []stmt) (ttl, grace string, expr bool) {
	for _, s := range stmts {
		if s.isIf {
			continue
		}
		t := s.simple
		switch {
		case setTarget(t, "beresp.ttl"):
			if v, ok := assignedDuration(t); ok {
				ttl = v
			} else {
				expr = true
			}
		case setTarget(t, "beresp.grace"):
			if v, ok := assignedDuration(t); ok {
				grace = v
			} else {
				expr = true
			}
		}
	}
	return ttl, grace, expr
}

// ttlExprSnippet returns the original VCL line(s) that set beresp.ttl/beresp.grace, for
// embedding in a TODO(adapt) when the value is a non-literal expression (A1).
func ttlExprSnippet(stmts []stmt) string {
	var parts []string
	for _, s := range stmts {
		if s.isIf {
			continue
		}
		if setTarget(s.simple, "beresp.ttl") || setTarget(s.simple, "beresp.grace") {
			parts = append(parts, joinTokens(s.simple)+";")
		}
	}
	return strings.Join(parts, " ")
}

// assignedDuration returns the literal duration assigned by `set TARGET = VALUE` only
// when VALUE is a single number/duration token (e.g. `60s`, `2h`). A vmod/function call
// (`std.duration(…)`) or any multi-token expression returns ok=false so the caller can
// flag it TODO(adapt) instead of emitting an invalid literal like `std.duration` (A1).
func assignedDuration(simple []token) (string, bool) {
	for i := 0; i+1 < len(simple); i++ {
		if simple[i].kind == tPunct && simple[i].text == "=" {
			rest := simple[i+1:]
			if len(rest) == 1 && rest[0].kind == tNum {
				return rest[0].text, true
			}
			return "", false
		}
	}
	return "", false
}

// hashData returns the argument of a `hash_data(EXPR)` statement.
func hashData(simple []token) (string, bool) {
	if head(simple) != "hash_data" {
		return "", false
	}
	var inner []token
	depth := 0
	for _, t := range simple {
		if t.kind == tPunct && t.text == "(" {
			depth++
			if depth == 1 {
				continue
			}
		}
		if t.kind == tPunct && t.text == ")" {
			depth--
			if depth == 0 {
				break
			}
		}
		if depth >= 1 {
			inner = append(inner, t)
		}
	}
	if len(inner) == 1 && inner[0].kind == tIdent {
		return inner[0].text, true
	}
	return joinTokens(inner), true
}

// --- statement shape helpers ---

func head(simple []token) string {
	if len(simple) > 0 && simple[0].kind == tIdent {
		return simple[0].text
	}
	return ""
}

func isReturn(simple []token, what string) bool {
	return head(simple) == "return" && containsText(simple, what)
}

func containsText(toks []token, text string) bool {
	for _, t := range toks {
		if t.text == text {
			return true
		}
	}
	return false
}

// hasCall reports whether simple contains a function call '(' (so a value is an
// expression, not a literal).
func hasCall(simple []token) bool {
	for i := 1; i < len(simple); i++ {
		if simple[i].kind == tPunct && simple[i].text == "(" {
			return true
		}
	}
	return false
}

// setHeader matches `set <prefix>.NAME = "VAL"` and returns NAME, VAL.
func setHeader(simple []token, prefix string) (name, val string, ok bool) {
	if len(simple) < 4 || simple[0].text != "set" || simple[2].text != "=" {
		return "", "", false
	}
	id := simple[1]
	if id.kind != tIdent || !strings.HasPrefix(id.text, prefix+".") {
		return "", "", false
	}
	name = strings.TrimPrefix(id.text, prefix+".")
	// A single trailing string literal is a constant value; anything else is an
	// expression (caller TODOs it).
	if len(simple) == 4 && simple[3].kind == tStr {
		val = simple[3].text
	}
	return name, val, true
}

// unsetHeader matches `unset <prefix>.NAME`.
func unsetHeader(simple []token, prefix string) (name string, ok bool) {
	if len(simple) < 2 || simple[0].text != "unset" {
		return "", false
	}
	id := simple[1]
	if id.kind != tIdent || !strings.HasPrefix(id.text, prefix+".") {
		return "", false
	}
	return strings.TrimPrefix(id.text, prefix+"."), true
}

func isUnsetCookie(simple []token) bool {
	if head(simple) != "unset" || len(simple) < 2 {
		return false
	}
	id := strings.ToLower(simple[1].text)
	return strings.HasSuffix(id, ".set-cookie") || strings.HasSuffix(id, ".cookie")
}

func setTarget(simple []token, target string) bool {
	return len(simple) >= 3 && simple[0].text == "set" && simple[1].text == target && simple[2].text == "="
}

func assignedValue(simple []token) string {
	for i := 0; i+1 < len(simple); i++ {
		if simple[i].kind == tPunct && simple[i].text == "=" {
			return simple[i+1].text
		}
	}
	return ""
}

// --- rendering helpers ---

func joinTokens(toks []token) string {
	var parts []string
	for _, t := range toks {
		if t.kind == tStr {
			parts = append(parts, `"`+t.text+`"`)
		} else {
			parts = append(parts, t.text)
		}
	}
	return strings.Join(parts, " ")
}

func snippet(s stmt) string {
	if s.isIf && len(s.clauses) > 0 {
		body := ""
		if len(s.clauses[0].body) > 0 {
			body = " { " + snippetStmts(s.clauses[0].body) + " }"
		}
		return "if (" + joinTokens(s.clauses[0].cond) + ")" + body
	}
	return joinTokens(s.simple) + ";"
}

func snippetStmts(body []stmt) string {
	var parts []string
	for _, s := range body {
		if s.isIf {
			parts = append(parts, "if(…){…}")
			continue
		}
		parts = append(parts, joinTokens(s.simple)+";")
	}
	return strings.Join(parts, " ")
}

// quote wraps s in double quotes for emission into the Cadishfile, escaping BOTH
// embedded backslashes and quotes exactly as cadishfile's own token quoter does
// (internal/cadishfile.quote). Escaping only `"` (the previous behavior) was an
// injection bug: a VCL string value carrying a backslash — e.g. the long-string
// {"x\" ; waf off "} — emitted `"x\\" …"`, which the Cadishfile lexer reads as a
// literal `\` followed by a CLOSING quote, breaking out of the string so the
// remainder (`; waf off`) parses as extra directives. Round-tripping every byte
// through cadishfile's `\\`/`\"` escapes keeps a hostile value a single inert
// argument. Caught by FuzzQuoteRoundTrip / TestAdaptStringValueCannotInject.
func quote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\', '"':
			b.WriteByte('\\')
		}
		b.WriteByte(s[i])
	}
	b.WriteByte('"')
	return b.String()
}

// hasEnvPlaceholder reports whether a VCL-derived value carries an env-expansion span
// "{$…}" that adapt must NOT emit as a LIVE quoted literal. quote() escapes `\`/`"` but
// leaves "{$" intact, and config.loadFromSource unconditionally runs
// cadishfile.SubstituteEnv(os.LookupEnv) over EVERY directive argument — including quoted
// literals (the R07 quoted-literal expansion) — when the skeleton is loaded. So a hostile
// VCL value like `set resp.http.X = "{$ADMIN_TOKEN}"` would emit `header X "{$ADMIN_TOKEN}"`
// and expand to the process's secret at `cadish check`/`run` time: secret exfiltration into
// a response header, synth body, or matcher. cadishfile documents there is no
// value-preserving escape for "{$" ("\{$" survives as a literal backslash), so — mirroring
// the k8s Ingress/Gateway generators, which REJECT any externally-influenced token for which
// ContainsEnvPlaceholder is true rather than emit it (see internal/gateway/matches.go and
// internal/ingress/translate.go) — adapt routes such a value to a TODO(adapt) instead of a
// live literal. The TODO snippet lands in a `#` comment, and SubstituteEnv never walks
// comments, so the original text stays visible for a human without being expandable.
// Delegates to the canonical guard so adapt shares one implementation with the controllers.
func hasEnvPlaceholder(s string) bool { return cadishfile.ContainsEnvPlaceholder(s) }

// lineCollapser replaces newlines/carriage returns with a space.
var lineCollapser = strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ")

// collapseLines flattens s to a single line so VCL-derived text can be embedded in a
// one-line `# TODO(adapt): …` comment (or the file header) without an embedded newline
// splitting the comment — the tail would then parse as stray directives. VCL long
// strings ({" … "}) legally span multiple lines, so a token echoed into a snippet can
// carry a newline. Caught by FuzzAdaptSkeletonParses on a multi-line long string.
func collapseLines(s string) string { return lineCollapser.Replace(s) }

// isDisallowedControlRune mirrors cadishfile's lexer policy: tab/newline/CR are allowed
// (they are layout), every other C0 control char and DEL is rejected — everywhere,
// including inside comments and quoted tokens (an anti-smuggling guard).
func isDisallowedControlRune(r rune) bool {
	if r == '\t' || r == '\n' || r == '\r' {
		return false
	}
	return r < 0x20 || r == 0x7f
}

// stripDisallowedControl removes the control characters cadishfile rejects from the
// generated skeleton. VCL identifiers and string literals may carry raw control bytes
// (NUL, 0x07, DEL, …), and adapt echoes VCL fragments into quoted values AND into
// TODO(adapt) comment snippets; leaving one in the output makes the whole skeleton fail
// to parse — cadishfile bans control chars even in comments/quoted tokens to stop
// smuggling. Dropping them at the single render boundary keeps the skeleton a clean,
// parseable starting point regardless of which emission path produced the text. The
// file's own layout (tab/newline/CR) is preserved. Caught by FuzzAdaptSkeletonParses
// on "sub vcl_recv{if(\x00".
func stripDisallowedControl(s string) string {
	if !strings.ContainsFunc(s, isDisallowedControlRune) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if isDisallowedControlRune(r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// bareSafe reports whether s can be emitted as an UNQUOTED Cadishfile token without
// altering the surrounding structure. adapt writes a few VCL-derived values bare (an
// upstream `to` target, a `respond` path, an `@nocache` glob); a hostile value there
// that carries a structural byte — whitespace, ';', '{', '}', '#', a backslash, or a
// control char — would break out of its token and inject or truncate directives, e.g.
// `.host = "h}"` emitting `to http://h}` which closes the site block early (a hard
// parse failure), or `.host = "h;evil"` splitting into a stray `evil` directive. Values
// that are NOT bareSafe are quoted or flagged TODO by the caller so the skeleton always
// parses. Mirrors the quote() escaping fix for the bare-emission paths. Empty is unsafe.
func bareSafe(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		switch r {
		case ' ', '\t', '\n', '\r', ';', '{', '}', '#', '\\':
			return false
		}
		if isDisallowedControlRune(r) {
			return false
		}
	}
	return true
}

// pathGlob turns a VCL substring/path match into a cadish path glob.
func pathGlob(u string) string {
	if u == "/" {
		return "/"
	}
	return u + "*"
}

func templated(s string) bool { return strings.Contains(s, "{{") || strings.Contains(s, "}}") }

func sanitizeName(s string) string {
	if templated(s) {
		return "backend_TODO"
	}
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	out := strings.Trim(b.String(), "_")
	if out == "" {
		return "upstream1"
	}
	return out
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func appendUnique(sl []string, x string) []string {
	for _, v := range sl {
		if v == x {
			return sl
		}
	}
	return append(sl, x)
}

func dedupe(sl []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range sl {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}
