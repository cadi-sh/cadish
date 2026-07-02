package pipeline

import (
	"strings"

	"github.com/cadi-sh/cadish/internal/cadishfile"
)

// HeaderOpKind is the kind of a header edit.
type HeaderOpKind int

const (
	// OpSet replaces (sets) the header to Value: `header NAME VALUE`.
	OpSet HeaderOpKind = iota
	// OpAppend adds a value without removing existing ones: `header +NAME VALUE`.
	OpAppend
	// OpRemove deletes the header: `header -NAME`.
	OpRemove
	// OpCacheStatus is the `header +cache_status NAME` special: at delivery the
	// engine materializes it into an OpSet writing the cache-status token (HIT /
	// MISS / HIT-STALE) into the header named by Name. It never appears in a
	// DeliverDecision (it is resolved away); it exists only in the compiled rules.
	OpCacheStatus
	// OpCacheKey is the `header +cache_key NAME [raw]` special: a delivery-only
	// debug header that emits the request's computed cache key into the header named
	// by Name — the 12-hex sha256 prefix by default, or the raw key string when
	// Value == "raw". Like OpCacheStatus the cache key is NOT in the deliver-phase
	// matchContext (it is the server-held key), so this op is NOT materialized into
	// an OpSet by applyHeaderRules; instead EvalDeliver surfaces the target name +
	// raw flag on the DeliverDecision (CacheKeyHeader/CacheKeyRaw) and the server
	// sets the header from the key it already holds. Value carries "raw" for the raw
	// form and is empty for the hash form.
	OpCacheKey
	// OpCacheAge is the `header +cache_age NAME` special: a delivery-only debug
	// header that emits the object's age in whole seconds (e.g. "45") under header
	// NAME on a cache HIT (fresh or stale). It is OMITTED on MISS and bypass (no
	// stored age). Like OpCacheKey the age is NOT in the deliver-phase matchContext
	// — it is derived from the freshness index / storedAt timestamp — so this op is
	// not materialized by applyHeaderRules; instead EvalDeliver surfaces the target
	// name on the DeliverDecision (CacheAgeHeader) and the server + edge worker
	// materialize the integer age from the object's storedAt time.
	OpCacheAge
	// OpCacheTTLRemaining is the `header +cache_ttl_remaining NAME` special: a
	// delivery-only debug header that emits the object's REMAINING fresh TTL in whole
	// seconds (freshUntil − now, floored at 0) under header NAME on a cache HIT (fresh
	// or stale) — the Varnish `X-TTL` complement to `+cache_age`'s `X-Age`. Like
	// OpCacheAge the value is NOT in the deliver-phase matchContext — it is derived from
	// the freshness index (storedAt + assigned TTL) — so this op is not materialized by
	// applyHeaderRules; EvalDeliver surfaces the target name on the DeliverDecision
	// (CacheTTLRemainingHeader) and the server + edge worker materialize the integer
	// remaining seconds from the object's stored TTL window. It is OMITTED on MISS and
	// bypass (no stored object); on a stale-in-grace HIT the remaining fresh TTL is 0.
	OpCacheTTLRemaining
)

// String renders the op kind (for debugging/tests).
func (k HeaderOpKind) String() string {
	switch k {
	case OpSet:
		return "set"
	case OpAppend:
		return "append"
	case OpRemove:
		return "remove"
	case OpCacheStatus:
		return "cache_status"
	case OpCacheKey:
		return "cache_key"
	case OpCacheAge:
		return "cache_age"
	case OpCacheTTLRemaining:
		return "cache_ttl_remaining"
	default:
		return "unknown"
	}
}

// HeaderOp is a single header edit to apply to a request or response.
type HeaderOp struct {
	Op    HeaderOpKind
	Name  string
	Value string
	// ValueTpl is set at compile time when Value contains a template placeholder
	// ({http.NAME} / {client_ip} / {host} / …) and so must be expanded against the
	// request before the op is emitted (dynamic header values, #17). It is false for
	// a plain literal value, which is emitted verbatim with zero per-request work.
	// The pipeline resolves the template (in applyHeaderRules); a HeaderOp surfaced
	// in a decision always carries a fully-resolved Value, so the server applies it
	// uniformly and never sees the template.
	ValueTpl bool
}

// headerRule is a compiled `header` directive: an optional scope plus one or more
// ops (a single directive may carry several, e.g. `header -A -B -C`). All ops fire
// together when the scope matches.
type headerRule struct {
	scope *scope
	ops   []HeaderOp
}

// parseHeaderOps parses the op portion of a `header` directive (after any scope).
// It supports multiple ops in one directive:
//
//	-NAME              remove
//	+NAME VALUE        append
//	+cache_status N    cache-status special (Name = N)
//	+cache_key N [raw] cache-key debug special (Name = N; Value="raw" for the raw form)
//	NAME VALUE         set
//
// Set/append consume the following token as the value; a quoted empty value is
// allowed, but a missing value for set/append is an error.
func parseHeaderOps(args []cadishfile.Arg, pos cadishfile.Pos) ([]HeaderOp, error) {
	if len(args) == 0 {
		return nil, &CompileError{Pos: pos, Msg: "header directive needs at least one operation"}
	}
	var ops []HeaderOp
	i := 0
	for i < len(args) {
		tok := args[i].Raw
		switch {
		case len(tok) > 1 && tok[0] == '-':
			ops = append(ops, HeaderOp{Op: OpRemove, Name: tok[1:]})
			i++
		case len(tok) > 1 && tok[0] == '+':
			name := tok[1:]
			if name == "cache_status" {
				if i+1 >= len(args) {
					return nil, &CompileError{Pos: pos, Msg: "header +cache_status needs a target header name"}
				}
				ops = append(ops, HeaderOp{Op: OpCacheStatus, Name: args[i+1].Raw})
				i += 2
				continue
			}
			if name == "cache_age" {
				if i+1 >= len(args) {
					return nil, &CompileError{Pos: pos, Msg: "header +cache_age needs a target header name"}
				}
				ops = append(ops, HeaderOp{Op: OpCacheAge, Name: args[i+1].Raw})
				i += 2
				continue
			}
			if name == "cache_ttl_remaining" {
				if i+1 >= len(args) {
					return nil, &CompileError{Pos: pos, Msg: "header +cache_ttl_remaining needs a target header name"}
				}
				ops = append(ops, HeaderOp{Op: OpCacheTTLRemaining, Name: args[i+1].Raw})
				i += 2
				continue
			}
			if name == "cache_key" {
				if i+1 >= len(args) {
					return nil, &CompileError{Pos: pos, Msg: "header +cache_key needs a target header name"}
				}
				op := HeaderOp{Op: OpCacheKey, Name: args[i+1].Raw}
				i += 2
				// The only allowed trailing modifier is `raw` (emit the raw key string
				// instead of its hash). Anything else is a compile error so a typo never
				// silently becomes a second header op.
				if i < len(args) {
					mod := args[i].Raw
					if mod != "raw" {
						return nil, &CompileError{Pos: pos, Msg: "header +cache_key " + op.Name + ": unknown modifier " + quote(mod) + " (the only allowed modifier is `raw`)"}
					}
					op.Value = "raw"
					i++
				}
				ops = append(ops, op)
				continue
			}
			if i+1 >= len(args) {
				return nil, &CompileError{Pos: pos, Msg: "header +" + name + " needs a value"}
			}
			val := args[i+1].Raw
			ops = append(ops, HeaderOp{Op: OpAppend, Name: name, Value: val, ValueTpl: hasPlaceholder(val)})
			i += 2
		default:
			if i+1 >= len(args) {
				return nil, &CompileError{Pos: pos, Msg: "header " + tok + " needs a value"}
			}
			val := args[i+1].Raw
			ops = append(ops, HeaderOp{Op: OpSet, Name: tok, Value: val, ValueTpl: hasPlaceholder(val)})
			i += 2
		}
	}
	return ops, nil
}

// parseShortCircuitHeaderBlock parses the optional `{ header … }` block of a
// `respond` / `redirect` directive (CAD-3): operator header ops applied to the
// short-circuit response itself. A respond/redirect answers in RECV — before the
// deliver phase exists — so the site's deliver-phase `header` directives never run
// on it; this block is how an operator attaches headers (the canonical case is
// `Cache-Control: no-store` on a personalized redirect, the original hand-written
// worker's pattern) to the synthetic response.
//
// The surface is deliberately NARROWER than the deliver-phase `header` directive,
// and every restriction is a LOUD compile error (never a silent drop):
//
//   - only `header` sub-directives are allowed (set `NAME VALUE`, append
//     `+NAME VALUE`, remove `-NAME`);
//   - no per-op @scope — the enclosing respond/redirect already selects the request;
//   - no delivery-phase specials (`+cache_status`/`+cache_key`/`+cache_age`/
//     `+cache_ttl_remaining`) — a short-circuit never touches the cache, so there is no
//     cache state to report;
//   - literal values only (v1): a template placeholder ({http.NAME}/{geo}/…) is
//     rejected, keeping the short-circuit response free of request reflection and
//     the edge projection trivially Go==JS (no template engine on this path);
//   - `Location` can never be set/removed — the redirect TARGET (and its
//     open-redirect authority guard) owns it; `Content-Length` is computed from the
//     body and likewise protected. Both are ALSO skipped defensively at runtime
//     (server handler + edge worker), belt and braces.
//
// Returns nil (no error) when the directive carries no block, so callers can wire
// it unconditionally.
func parseShortCircuitHeaderBlock(d *cadishfile.Directive, directive string) ([]HeaderOp, error) {
	if !d.HasBlock {
		return nil, nil
	}
	var ops []HeaderOp
	for _, bn := range d.Block {
		bd, ok := bn.(*cadishfile.Directive)
		if !ok {
			continue
		}
		if bd.Name != "header" {
			hint := ""
			if directive == "redirect" {
				hint = " (for the translation-map form write `redirect CODE map { … }`)"
			}
			return nil, &CompileError{Pos: bd.Pos, Msg: directive + " block: only `header` ops are allowed, got " + quote(bd.Name) + hint}
		}
		if len(bd.Args) > 0 && bd.Args[0].Kind == cadishfile.ArgMatcherRef {
			return nil, &CompileError{Pos: bd.Args[0].Pos, Msg: directive + " block: a header op cannot carry its own @scope — the enclosing " + directive + " already selects the request"}
		}
		parsed, err := parseHeaderOps(bd.Args, bd.Pos)
		if err != nil {
			return nil, err
		}
		for _, op := range parsed {
			switch op.Op {
			case OpSet, OpAppend, OpRemove:
			default:
				return nil, &CompileError{Pos: bd.Pos, Msg: directive + " block: `header +" + op.Op.String() + "` is a delivery-phase special — a " + directive + " short-circuit never touches the cache, so there is no cache state to report"}
			}
			if op.ValueTpl {
				return nil, &CompileError{Pos: bd.Pos, Msg: directive + " block: header " + op.Name + " value carries a template placeholder — only literal values are supported on a short-circuit response (v1)"}
			}
			if strings.EqualFold(op.Name, "Location") {
				return nil, &CompileError{Pos: bd.Pos, Msg: directive + " block: the Location header cannot be set by a header op — the redirect TARGET owns it (open-redirect defense)"}
			}
			if strings.EqualFold(op.Name, "Content-Length") {
				return nil, &CompileError{Pos: bd.Pos, Msg: directive + " block: Content-Length is computed from the body and cannot be overridden"}
			}
			ops = append(ops, op)
		}
	}
	if len(ops) == 0 {
		return nil, &CompileError{Pos: d.Pos, Msg: directive + " block must contain at least one `header` op"}
	}
	return ops, nil
}
