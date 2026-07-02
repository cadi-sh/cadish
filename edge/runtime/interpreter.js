// interpreter.js — the Cadish Edge IR interpreter.
//
// A faithful, PURE port of the Go matcher switch (internal/pipeline/matcher.go)
// and the EvalRequest / EvalResponse / EvalDeliver phase walk
// (internal/pipeline/pipeline.go) over the EdgeIR contract (internal/edgeir).
//
// All "logic" lives here, driven entirely by the IR the Go `cadish` binary emits
// — the worker never sees the Cadishfile. This module does NO I/O: it turns an IR
// + a plain request object (+ optional origin status/headers + cache status) into
// the same DECISIONS the Go pipeline produces. The cross-runtime conformance suite
// (test/conformance) proves Go and JS decide identically for the same (IR, request).
//
// Keep this in lockstep with the Go pipeline: a change to the Go matcher/eval
// semantics must be mirrored here, and the conformance suite must stay green.

// v8 (D102) adds the deploy-plane-only EdgeIR.routeExclusions; no runtime semantics
// change. Bumped in lockstep with internal/edgeir.IRVersion so the baked version check
// matches the runtime.
export const IR_VERSION = 9;

// ---------------------------------------------------------------------------
// Header / cookie / host helpers (port of net/http + request.go semantics).
// ---------------------------------------------------------------------------

// canonicalHeaderKey mirrors textproto.CanonicalMIMEHeaderKey: upper-case the
// first letter and any letter after '-', lower-case the rest. Non-token bytes
// leave the key unchanged (returned as-is), matching Go's fast bail-out.
export function canonicalHeaderKey(name) {
  if (name === "") return name;
  let out = "";
  let upper = true;
  for (let i = 0; i < name.length; i++) {
    let c = name[i];
    const code = name.charCodeAt(i);
    // Only ASCII letters are case-folded; a non-token byte makes Go return the
    // header verbatim. We keep it simple: fold ASCII letters, pass the rest.
    if (upper && c >= "a" && c <= "z") c = c.toUpperCase();
    else if (!upper && c >= "A" && c <= "Z") c = c.toLowerCase();
    out += c;
    upper = code === 0x2d; // next char is upper-cased iff this one is '-'
  }
  return out;
}

// isControlByteCode reports whether a code unit is an ASCII control byte (0x00-0x1f or
// 0x7f DEL) — the bytes pipeline.isControlByte strips. Only ASCII controls are single
// code units, so a code-unit scan is byte-faithful for them (a multi-byte UTF-8 char's
// continuation bytes are 0x80-0xbf and are never in range on either side).
function isControlByteCode(code) {
  return code < 0x20 || code === 0x7f;
}

function hasControlByteStr(s) {
  for (let i = 0; i < s.length; i++) {
    if (isControlByteCode(s.charCodeAt(i))) return true;
  }
  return false;
}

function stripControlByteStr(s) {
  let out = "";
  for (let i = 0; i < s.length; i++) {
    if (!isControlByteCode(s.charCodeAt(i))) out += s[i];
  }
  return out;
}

// goPathClean is a byte-faithful port of Go's path.Clean (the lexical cleaner
// pipeline.NormalizePath uses): collapse duplicate slashes, drop "." elements, and
// resolve ".." against the preceding element (or drop a rooted leading ".."). The
// empty path becomes ".". Ported line-for-line from the Go lazybuf loop so the edge
// and the server canonicalize a path IDENTICALLY (F10). Backtracking pops the last
// element AND its preceding slash (matching Go's out.w-- walk over the removed byte).
function goPathClean(p) {
  if (p === "") return ".";
  const rooted = p.charCodeAt(0) === 0x2f; // '/'
  const n = p.length;
  const out = [];
  let r = 0;
  let dotdot = 0;
  if (rooted) {
    out.push("/");
    r = 1;
    dotdot = 1;
  }
  while (r < n) {
    if (p[r] === "/") {
      // empty path element
      r++;
    } else if (p[r] === "." && (r + 1 === n || p[r + 1] === "/")) {
      // "." element
      r++;
    } else if (p[r] === "." && p[r + 1] === "." && (r + 2 === n || p[r + 2] === "/")) {
      // ".." element: remove the last written element back to the last slash.
      r += 2;
      if (out.length > dotdot) {
        // backtrack: pop the last char, then keep popping until the popped char is '/'
        let removed = out.pop();
        while (out.length > dotdot && removed !== "/") {
          removed = out.pop();
        }
      } else if (!rooted) {
        // cannot backtrack, but not rooted, so append a ".." element.
        if (out.length > 0) out.push("/");
        out.push(".");
        out.push(".");
        dotdot = out.length;
      }
    } else {
      // real path element: add a separating slash if needed, then copy the element.
      if ((rooted && out.length !== 1) || (!rooted && out.length !== 0)) out.push("/");
      for (; r < n && p[r] !== "/"; r++) out.push(p[r]);
    }
  }
  if (out.length === 0) return ".";
  return out.join("");
}

// edgeNormalizePath is the byte-faithful port of pipeline.NormalizePath (Go server +
// conformance): strip ASCII control bytes, then goPathClean, re-appending a meaningful
// trailing slash and mapping the empty path to "/". Run in newRequest (BEFORE any matcher
// or cache-key rendering) so the edge keys and path-ACL-decides on the SAME canonical path
// the Go server does — closing the F10 divergence (`//admin/secret`→`/admin/secret`,
// `/a//b`→`/a/b`, `/a//`→`/a/`, control bytes stripped). Idempotent, so a pre-normalized
// input (a runtime test) is unchanged.
function edgeNormalizePath(p) {
  if (p === "") return "/";
  if (hasControlByteStr(p)) {
    p = stripControlByteStr(p);
    if (p === "") return "/";
  }
  const cleaned = goPathClean(p);
  if (cleaned === p) return p;
  if (p.length > 1 && p[p.length - 1] === "/" && cleaned !== "/") return cleaned + "/";
  return cleaned;
}

// newRequest normalizes a plain request object into the interpreter's internal
// shape: a canonicalized header map (name -> [values]), a query map (name ->
// [values]), and the scalar fields. Geo/device are INPUTS (the server pre-pass /
// the edge geo injection resolved them); the interpreter only reads them. The path is
// canonicalized here (edgeNormalizePath) so EVERY caller — the real worker (buildIReq)
// and the conformance harness (decide) — matches + keys on the same path the Go server's
// normalizePath produces (F10).
export function newRequest(input) {
  const header = new Map();
  const rawHeader = input.header || {};
  for (const k of Object.keys(rawHeader)) {
    const ck = canonicalHeaderKey(k);
    const v = rawHeader[k];
    const arr = Array.isArray(v) ? v.slice() : [v];
    if (header.has(ck)) header.set(ck, header.get(ck).concat(arr));
    else header.set(ck, arr);
  }
  const query = new Map();
  const rawQuery = input.query || {};
  for (const k of Object.keys(rawQuery)) {
    const v = rawQuery[k];
    query.set(k, Array.isArray(v) ? v.slice() : [v]);
  }
  return {
    method: input.method || "",
    host: input.host || "",
    path: edgeNormalizePath(input.path || ""),
    query,
    header,
    clientIP: input.clientIP || "",
    // scheme backs the {proto}/{scheme} token: "https" when the original request
    // reached the edge over TLS, else "http". Accept an explicit scheme string or
    // a boolean `tls` flag (the conformance fixture / worker shapes); default http.
    scheme: input.scheme || (input.tls ? "https" : "http"),
    device: input.device || "",
    geo: input.geo || "",
    geoContinent: input.geoContinent || "",
    geoRegion: input.geoRegion || "",
  };
}

function reqMethod(req) {
  return (req.method || "GET").toUpperCase();
}

function headerGet(req, name) {
  const v = req.header.get(canonicalHeaderKey(name));
  return v && v.length ? v[0] : "";
}

// headerCombined returns ALL values of a header joined as one RFC 9110 §5.3 field-value
// (comma+space) — what a compliant origin sees for a multi-line header. Every CACHE-KEY-
// influencing reader (the header:NAME key token, normalize/tenant from a header) MUST use it,
// NOT headerGet's first value, or two distinct requests collapse onto one key while the origin
// uses the combined value (cross-tenant poison). Mirrors Go Request.headerCombined.
function headerCombined(req, name) {
  const v = req.header.get(canonicalHeaderKey(name));
  if (!v || v.length === 0) return "";
  return v.length === 1 ? v[0] : v.join(", ");
}

// headerValues returns ALL values of a header (the canonicalized array), or [] when
// absent. The header_regex matcher OR-matches its RegExp across every value, mirroring
// the Go matcher's headerValues helper.
function headerValues(req, name) {
  const v = req.header.get(canonicalHeaderKey(name));
  return v && v.length ? v : [];
}

function headerPresent(req, name) {
  return req.header.has(canonicalHeaderKey(name));
}

function queryGet(req, name) {
  const v = req.query.get(name);
  return v && v.length ? v[0] : "";
}

// parseCookies parses the request "Cookie" header into [{name, value}], mirroring
// pipeline.parseLenientCookies: split on ';', trim, split on the first '=', strip
// surrounding quotes from the value. CRITICAL: a request may carry MULTIPLE Cookie
// header lines; Go's lenientCookies joins them ALL with "; " before parsing (request.go),
// so a cookie on a 2nd/Nth line is still seen. Reading only headerGet's FIRST value here
// silently HID later-line cookies — diverging from the server on the cookie matcher,
// cookie_json, the cache-key cookie token, and the credential-coverage gate (a request
// the server passes/keys gets edge-cached under a cookie-less key → cross-user serving).
// Join every Cookie line the same way Go does.
function parseCookies(req) {
  const lines = req.header.get(canonicalHeaderKey("Cookie"));
  const raw = lines && lines.length ? (lines.length === 1 ? lines[0] : lines.join("; ")) : "";
  // Per-request memo (CAD-55 perf): parseCookies is called ~5-10×/request (the cookie
  // matcher, cookie_json, the cache-key cookie token, the credential-coverage gate). Memoize
  // by the raw Cookie CONTENT — not by request identity — so the memo is invalidated exactly
  // when entry.handle mutates the Cookie header (cookie_allow filter, then the COOKIE-NORM
  // strip): a different raw value re-parses, an unchanged one returns the cached array. The
  // returned array is treated read-only by every caller, so sharing it is safe. A masked/spread
  // request clone shares the same header object, so the content key stays correct across clones.
  // LOAD-BEARING INVARIANT: the ONLY request field entry.handle mutates mid-decide is the Cookie
  // header (re-set after cookie_allow filtering). This memo (and resolveUpstream's) is keyed on
  // that. If a future feature mutates path/query/host or any other header mid-request, these
  // memos go stale — invalidate or remove them FIRST.
  if (req && req._cookieRaw === raw && req._cookieParsed !== undefined) return req._cookieParsed;
  if (!raw) {
    if (req) {
      req._cookieRaw = raw;
      req._cookieParsed = [];
    }
    return [];
  }
  const out = [];
  for (let part of raw.split(";")) {
    part = part.trim();
    if (part === "") continue;
    const eq = part.indexOf("=");
    let name, value;
    if (eq < 0) {
      name = part;
      value = "";
    } else {
      name = part.slice(0, eq).trim();
      value = part.slice(eq + 1).trim();
    }
    if (name === "") continue;
    if (value.length >= 2 && value.startsWith('"') && value.endsWith('"')) {
      value = value.slice(1, -1);
    }
    out.push({ name, value });
  }
  if (req) {
    req._cookieRaw = raw;
    req._cookieParsed = out;
  }
  return out;
}

function cookieValue(req, name) {
  for (const c of parseCookies(req)) if (c.name === name) return c.value;
  return "";
}

function cookiePresent(req, name) {
  for (const c of parseCookies(req)) if (c.name === name) return true;
  return false;
}

function cookieNamePrefixPresent(req, prefix) {
  for (const c of parseCookies(req)) if (c.name.startsWith(prefix)) return true;
  return false;
}

// cookieRawJSON returns {present, value} for a named cookie, distinguishing absent
// from present-with-empty-value (mirrors pipeline.cookieRaw): the JSON matcher
// fails closed on an empty value at the parse, not at the presence check.
function cookieRawJSON(req, name) {
  for (const c of parseCookies(req)) if (c.name === name) return { present: true, value: c.value };
  return { present: false, value: "" };
}

// --- cookie_json / header_json field engine (port of cookie_json.go, D54) -------

const JSON_VALUE_SIZE_CAP = 8 * 1024; // raw value byte cap; over => false, no parse
const JSON_DEPTH_CAP = 32; // nesting depth cap

// jsonDecodeCookieValue percent-decodes a raw value ONCE before parsing (JSON
// cookies are commonly %7B…-encoded). A value with no '%' is returned as-is; an
// invalid escape falls back to the raw value (fail-open to the parser, which then
// fails closed on malformed JSON).
function jsonDecodeCookieValue(raw) {
  if (raw.indexOf("%") < 0) return raw;
  try {
    return decodeURIComponent(raw);
  } catch (_e) {
    return raw;
  }
}

// jsonDepthOK rejects a parsed value that nests deeper than JSON_DEPTH_CAP anywhere,
// mirroring the Go decoder's depth guard (the Go side bounds the streaming decode;
// here we bound the already-parsed tree, which is equivalent for the bounded inputs
// the size cap admits).
function jsonDepthOK(v, depth) {
  if (depth > JSON_DEPTH_CAP) return false;
  if (v === null || typeof v !== "object") return true;
  if (Array.isArray(v)) {
    for (const e of v) if (!jsonDepthOK(e, depth + 1)) return false;
    return true;
  }
  for (const k of Object.keys(v)) if (!jsonDepthOK(v[k], depth + 1)) return false;
  return true;
}

// jsonResolveField parses raw (already percent-decoded) and walks the dotted path,
// returning {found, value} for an existing, non-null SCALAR leaf coerced to its
// JSON string form (true->"true", numbers->source digits, strings->themselves).
// ANY anomaly (over-size, malformed JSON, too-deep, missing/extra structure, a
// non-scalar or null leaf) yields found=false.
function jsonResolveField(raw, segs) {
  if (raw.length > JSON_VALUE_SIZE_CAP) return { found: false, value: "" };
  if (segs.length === 0) return { found: false, value: "" };
  let doc;
  try {
    doc = JSON.parse(raw);
  } catch (_e) {
    return { found: false, value: "" };
  }
  if (!jsonDepthOK(doc, 0)) return { found: false, value: "" };
  let cur = doc;
  for (const seg of segs) {
    if (cur === null || typeof cur !== "object") return { found: false, value: "" };
    if (seg.isIndex) {
      if (!Array.isArray(cur)) return { found: false, value: "" };
      if (seg.index < 0 || seg.index >= cur.length) return { found: false, value: "" };
      cur = cur[seg.index];
    } else {
      if (Array.isArray(cur)) return { found: false, value: "" };
      if (!Object.prototype.hasOwnProperty.call(cur, seg.key)) return { found: false, value: "" };
      cur = cur[seg.key];
    }
  }
  // Coerce the scalar leaf. Objects/arrays/null are "no usable value".
  if (cur === null) return { found: false, value: "" };
  switch (typeof cur) {
    case "boolean":
      return { found: true, value: cur ? "true" : "false" };
    case "number": {
      // PARITY (Finding C #1): Go coerces a numeric leaf to its EXACT JSON source
      // digits (json.Number.String()), e.g. 1e3 -> "1e3", 1.0 -> "1.0",
      // 1.50 -> "1.50". JS String(n) would re-render the parsed double (1e3 -> "1000",
      // 1.0 -> "1", 1.50 -> "1.5") and diverge. We instead extract the leaf number's
      // RAW source substring from `raw` so both runtimes carry the identical digits.
      // JSON.parse above already validated structure/depth/path and confirmed the leaf
      // is a number, so the source scan navigates the same path and cannot fail; if it
      // ever did, fail closed (found=false) rather than emit a divergent double.
      const src = jsonRawNumberSource(raw, segs);
      if (src === null) return { found: false, value: "" };
      return { found: true, value: src };
    }
    case "string":
      return { found: true, value: cur };
    default: // object/array
      return { found: false, value: "" };
  }
}

// jsonRawNumberSource scans the raw (already percent-decoded) JSON text, navigates
// the dotted path, and returns the EXACT source substring of the leaf number (so it
// matches Go's json.Number — see Finding C #1). On a duplicate object key it keeps
// the LAST occurrence, matching JSON.parse (Finding C #3). Returns null if the path
// does not resolve to a number (the caller has already confirmed via JSON.parse that
// it does, so null is a defensive fail-closed). It is a minimal recursive-descent
// JSON reader: it understands strings (with escapes), numbers, literals, objects and
// arrays well enough to locate the leaf; full validation lives in JSON.parse.
function jsonRawNumberSource(raw, segs) {
  const s = raw;
  let i = 0;
  const n = s.length;

  function skipWs() {
    while (i < n) {
      const c = s[i];
      if (c === " " || c === "\t" || c === "\n" || c === "\r") i++;
      else break;
    }
  }
  // readString consumes a JSON string starting at s[i] === '"', returning its decoded
  // value (used to compare object keys); leaves i past the closing quote.
  function readString() {
    i++; // opening quote
    let out = "";
    while (i < n) {
      const c = s[i++];
      if (c === '"') return out;
      if (c === "\\") {
        const e = s[i++];
        switch (e) {
          case '"': out += '"'; break;
          case "\\": out += "\\"; break;
          case "/": out += "/"; break;
          case "b": out += "\b"; break;
          case "f": out += "\f"; break;
          case "n": out += "\n"; break;
          case "r": out += "\r"; break;
          case "t": out += "\t"; break;
          case "u": {
            const hex = s.slice(i, i + 4);
            i += 4;
            out += String.fromCharCode(parseInt(hex, 16));
            break;
          }
          default: out += e; break;
        }
      } else {
        out += c;
      }
    }
    return out; // unterminated — JSON.parse already rejected this case
  }
  // skipValue advances i past one complete JSON value (string, number, literal,
  // object, or array). Used to step over non-target siblings.
  function skipValue() {
    skipWs();
    const c = s[i];
    if (c === '"') {
      readString();
      return;
    }
    if (c === "{" || c === "[") {
      const close = c === "{" ? "}" : "]";
      i++;
      while (i < n) {
        skipWs();
        if (s[i] === close) {
          i++;
          return;
        }
        if (s[i] === ",") {
          i++;
          continue;
        }
        if (c === "{") {
          skipWs();
          readString(); // key
          skipWs();
          i++; // ':'
        }
        skipValue();
      }
      return;
    }
    // number / true / false / null: run to a structural delimiter.
    while (i < n && !",}]: \t\n\r".includes(s[i])) i++;
  }
  // numberSource captures the raw substring of a number at s[i].
  function numberSource() {
    const start = i;
    while (i < n && !",}]: \t\n\r".includes(s[i])) i++;
    return s.slice(start, i);
  }

  // resolve walks segs[depth:] against the value at s[i], returning the leaf number
  // source or null. On a duplicate object key it keeps the LAST match.
  function resolve(depth) {
    skipWs();
    if (depth >= segs.length) {
      // Leaf position: must be a number for our purposes.
      skipWs();
      const c = s[i];
      if (c === "-" || (c >= "0" && c <= "9")) return numberSource();
      skipValue();
      return null;
    }
    const seg = segs[depth];
    const c = s[i];
    if (seg.isIndex) {
      if (c !== "[") {
        skipValue();
        return null;
      }
      i++;
      let idx = 0;
      let found = null;
      while (i < n) {
        skipWs();
        if (s[i] === "]") {
          i++;
          break;
        }
        if (s[i] === ",") {
          i++;
          continue;
        }
        if (idx === seg.index) {
          found = resolve(depth + 1);
        } else {
          skipValue();
        }
        idx++;
      }
      return found;
    }
    if (c !== "{") {
      skipValue();
      return null;
    }
    i++;
    let found = null;
    while (i < n) {
      skipWs();
      if (s[i] === "}") {
        i++;
        break;
      }
      if (s[i] === ",") {
        i++;
        continue;
      }
      skipWs();
      const key = readString();
      skipWs();
      i++; // ':'
      if (key === seg.key) {
        found = resolve(depth + 1); // LAST occurrence wins
      } else {
        skipValue();
      }
    }
    return found;
  }

  try {
    return resolve(0);
  } catch (_e) {
    return null; // defensive: JSON.parse already validated, so this is unreachable
  }
}

// splitJSONPath splits a dotted PATH into segments; an all-digit segment is an
// array index. Mirrors pipeline.compileJSONPath (the IR already validated the path,
// so this is a faithful re-split, not a re-validation).
function splitJSONPath(path) {
  const out = [];
  for (const p of path.split(".")) {
    if (p.length > 0 && /^[0-9]+$/.test(p)) {
      out.push({ isIndex: true, index: Number(p) });
    } else {
      out.push({ isIndex: false, key: p });
    }
  }
  return out;
}

// jsonFieldMatch applies the cookie-matcher semantics over a resolved field:
// missing source => false; no values => presence (non-null scalar); else OR-equals.
function jsonFieldMatch(raw, present, segs, values) {
  if (!present) return false;
  const res = jsonResolveField(jsonDecodeCookieValue(raw), segs);
  if (!res.found) return false;
  if (!values || values.length === 0) return true;
  return values.includes(res.value);
}

// responseCookieNames parses Set-Cookie headers from a response header map (an
// object name -> string|[string]) into the set of cookie names they set.
function responseCookieNames(respHeader) {
  if (!respHeader) return [];
  let vals = null;
  for (const k of Object.keys(respHeader)) {
    if (canonicalHeaderKey(k) === "Set-Cookie") {
      const v = respHeader[k];
      vals = Array.isArray(v) ? v : [v];
      break;
    }
  }
  if (!vals) return [];
  const names = [];
  for (const sc of vals) {
    if (!sc) continue;
    const eq = sc.indexOf("=");
    const semi = sc.indexOf(";");
    let end = eq;
    if (semi >= 0 && semi < eq) end = semi; // malformed, no name=value
    if (eq < 0) continue;
    const name = sc.slice(0, eq).trim();
    if (name !== "") names.push(name);
  }
  return names;
}

function respHeaderGet(respHeader, name) {
  if (!respHeader) return "";
  for (const k of Object.keys(respHeader)) {
    if (canonicalHeaderKey(k) === canonicalHeaderKey(name)) {
      const v = respHeader[k];
      return Array.isArray(v) ? (v.length ? v[0] : "") : v;
    }
  }
  return "";
}

// normalizeHost lower-cases a host, strips any trailing :port (port-after-] for
// IPv6), and strips an FQDN trailing dot (WB1), mirroring request.go normalizeHost.
export function normalizeHost(host) {
  host = (host || "").trim().toLowerCase();
  if (host === "") return "";
  let h = host;
  if (host.startsWith("[")) {
    const i = host.lastIndexOf("]");
    if (i >= 0 && host.slice(i + 1).startsWith(":")) h = host.slice(0, i + 1);
  } else {
    const i = host.lastIndexOf(":");
    if (i >= 0) {
      const colons = (host.match(/:/g) || []).length;
      // A hostname/IPv4 cannot contain a colon, so a SINGLE colon is always a host:port
      // delimiter — strip it whatever the "port" is, matching Go's normalizeHost /
      // net.SplitHostPort so a `host:zzz` cannot fork the cache key. A bare IPv6 (multiple
      // colons) is left intact; bracketed [::1]:port is handled above.
      if (colons === 1) h = host.slice(0, i);
    }
  }
  // FQDN trailing dot: `example.com.` is the same host as `example.com`.
  return h.endsWith(".") ? h.slice(0, -1) : h;
}

// ---------------------------------------------------------------------------
// Glob / pattern matching (port of glob.go).
// ---------------------------------------------------------------------------

// matchGlob implements the part-list glob: '*' matches any run of characters.
function matchGlob(pattern, s) {
  const leadingStar = pattern.startsWith("*");
  const trailingStar = pattern.endsWith("*");
  let parts = pattern.split("*").filter((p) => p !== "");
  if (parts.length === 0) return true; // all stars
  if (!leadingStar) {
    if (!s.startsWith(parts[0])) return false;
    s = s.slice(parts[0].length);
    parts = parts.slice(1);
  }
  let suffix = "";
  if (!trailingStar && parts.length > 0) {
    suffix = parts[parts.length - 1];
    parts = parts.slice(0, -1);
  }
  for (const p of parts) {
    const i = s.indexOf(p);
    if (i < 0) return false;
    s = s.slice(i + p.length);
  }
  if (suffix !== "") return s.endsWith(suffix);
  return true;
}

// matchPathPattern matches one path pattern (exact, "*", or a glob — the prefix
// case "/a/*" is just a trailing-star glob). OR semantics live in the caller.
function matchPathPattern(pattern, path) {
  if (pattern === "*") return true;
  if (!pattern.includes("*")) return path === pattern;
  return matchGlob(pattern, path);
}

// matchHostPattern matches one host pattern: an exact host or a "*.suffix"
// wildcard, against a normalized host. The "*." wildcard is SUFFIX-ONLY and does
// NOT match the bare apex — mirroring the Go `host` matcher (pipeline.hostSet.Match,
// which stores ".example.com" and tests HasSuffix only). So `*.example.com` matches
// `a.example.com` but NOT `example.com`. (This is the scope `host` matcher; the
// redirect-trust path has its own trustedHostMatch and is intentionally different.)
function matchHostPattern(pattern, host) {
  pattern = pattern.toLowerCase();
  if (pattern.startsWith("*.")) {
    return host.endsWith(pattern.slice(1)); // ".example.com" — suffix only, no apex
  }
  return host === pattern;
}

// nameGlobMatch matches a param/name against a set of patterns (exact, "*"
// matchAll, and globs) — port of nameGlobSet.match.
function nameGlobMatch(patterns, name) {
  for (const p of patterns || []) {
    if (p === "*") return true;
    if (!p.includes("*")) {
      if (name === p) return true;
    } else if (matchGlob(p, name)) return true;
  }
  return false;
}

// ---------------------------------------------------------------------------
// Matcher evaluation (port of matcher.go match()).
// ---------------------------------------------------------------------------

// compiledRegExp caches (source, flags) → RegExp so a path_regex/host_regex matcher
// or a redirect rule compiles its pattern ONCE, not on every request (the worker
// evaluates these on the per-request hot path). Bounded by the number of distinct
// regex sources in the IR (small and fixed per deploy).
//
// `flags` is the JS RegExp flag string the Go projector lifted off any RE2 inline
// flag group (`(?i)`, `(?is)`, …) — JavaScript cannot compile inline `(?flags)`
// groups, so the projector emits `{regex, regexFlags}` and we compile
// `new RegExp(regex, flags)` (BUG-1). A pattern the projector could NOT faithfully
// translate is never sent here (it is marked regexUntranslatable + delegated).
const _reCache = new Map();
export function compiledRegExp(src, flags) {
  const key = (flags || "") + "\0" + src;
  let re = _reCache.get(key);
  if (re === undefined) {
    re = new RegExp(src, flags || "");
    _reCache.set(key, re);
  }
  return re;
}

// matchOne evaluates a single IR matcher against the context.
function matchOne(ir, m, ctx) {
  const req = ctx.req;
  // A server-only matcher kind (`ip`/`upstream_healthy` — no edge analogue: real-client-IP
  // ACL / live lb-pool liveness) is marked serverOnly + delegated by the Go projector; fail
  // it CLOSED here so it never silently matches if one slipped into the IR (Fix #4),
  // mirroring regexUntranslatable. (`all`/`query` became edge-native in v7 and have cases
  // below.)
  if (m.serverOnly) return false;
  switch (m.kind) {
    case "path":
      return (m.patterns || []).some((p) => matchPathPattern(p, req.path));
    case "path_regex":
      // A regex the Go projector could not faithfully translate to a JS RegExp is
      // marked untranslatable + delegated: fail it CLOSED here (never compile a
      // crashing/divergent pattern). BUG-1.
      if (m.regexUntranslatable) return false;
      return compiledRegExp(m.regex, m.regexFlags).test(req.path);
    case "host":
      return (m.patterns || []).some((p) => matchHostPattern(p, normalizeHost(req.host)));
    case "host_regex":
      if (m.regexUntranslatable) return false;
      return compiledRegExp(m.regex, m.regexFlags).test(normalizeHost(req.host));
    case "header": {
      if (!m.values || m.values.length === 0) return headerPresent(req, m.name);
      // OR across ALL header values (WAF1, mirrors the Go matcher): a benign first line
      // must not HIDE a blocked second line and bypass a deny/block access-control rule.
      return headerValues(req, m.name).some((v) => m.values.includes(v));
    }
    case "header_regex": {
      // RE2 regex on a request header value (the Accept-Language language gate). A
      // regex the Go projector could not faithfully translate is failed CLOSED (BUG-1),
      // identical to path_regex/host_regex. Multi-valued header → match if ANY value
      // matches, mirroring the Go matcher's headerValues OR.
      if (m.regexUntranslatable) return false;
      const re = compiledRegExp(m.regex, m.regexFlags);
      return headerValues(req, m.name).some((v) => re.test(v));
    }
    case "method":
      return (m.methods || []).includes(reqMethod(req));
    case "upstream":
      return (m.upstreams || []).includes(ctx.upstream);
    case "content_type": {
      if (!ctx.respHeader) return false;
      const ct = respHeaderGet(ctx.respHeader, "Content-Type").toLowerCase();
      if (ct === "") return false;
      return (m.contentTypes || []).some((want) => ct.includes(want));
    }
    case "resp_header": {
      // RESPONSE-phase: a named origin response header value (exact or `*`-glob). Mirrors
      // the Go matcher (matcher.go kindRespHeader): nil respHeader (request/origin-error
      // phase) never fires; name match is case-insensitive (respHeaderValues canonicalizes);
      // multi-valued header matches if ANY value matches; no values => presence. Values are
      // matched with the SAME name-glob engine (nameGlobMatch) the server's respValues uses.
      if (!ctx.respHeader) return false;
      const vals = respHeaderValues(ctx.respHeader, m.name);
      if (!m.values || m.values.length === 0) return vals.length > 0;
      return vals.some((v) => nameGlobMatch(m.values, v));
    }
    case "cookie": {
      if (m.glob) return cookieNamePrefixPresent(req, m.name);
      if (!m.values || m.values.length === 0) return cookiePresent(req, m.name);
      const v = cookieValue(req, m.name);
      return m.values.includes(v);
    }
    case "cookie_json": {
      const c = cookieRawJSON(req, m.name);
      return jsonFieldMatch(c.value, c.present, splitJSONPath(m.jsonPath), m.values);
    }
    case "header_json": {
      // OR across ALL header values (mirrors Go's kindHeaderJSON: it iterates
      // c.req.Header.Values(name)). A client can split a header across lines with a
      // benign first line to hide a malicious JSON value on a later line from a
      // deny/respond/pass gate (the header_json twin of the cookie_json evasion the Go
      // server closed); checking only headerGet's first value re-opened it at the edge.
      const segs = splitJSONPath(m.jsonPath);
      return headerValues(req, m.name).some((raw) => jsonFieldMatch(raw, true, segs, m.values));
    }
    case "set_cookie": {
      if (!ctx.respHeader) return false;
      const names = responseCookieNames(ctx.respHeader);
      if (names.length === 0) return false;
      if (!m.cookieNames || m.cookieNames.length === 0) return true;
      return names.some((n) => m.cookieNames.includes(n));
    }
    case "classify": {
      const got = classifyResolve(ir, m.classifyToken, ctx);
      const eq = got === m.classifyValue;
      return m.classifyNegate ? !eq : eq;
    }
    case "geo": {
      let got = "";
      if (m.geoGranularity === "continent") got = req.geoContinent;
      else if (m.geoGranularity === "region") got = req.geoRegion;
      else got = req.geo;
      if (got === "") return false;
      return (m.geoValues || []).includes(got);
    }
    case "query_present": {
      if (req.query.size === 0) return false;
      const nonEmpty = m.queryNamesNonEmpty;
      const hasNonEmptySet = nonEmpty && nonEmpty.length > 0;
      for (const [name, vals] of req.query.entries()) {
        if (!nameGlobMatch(m.queryNames, name)) continue;
        // If this name is in the non-empty subset, require ≥1 non-empty value —
        // Varnish `=[^&]+` parity: `?t=` (empty) does NOT match `t+`, `?t=abc` does.
        if (hasNonEmptySet && nameGlobMatch(nonEmpty, name)) {
          if (vals.some((v) => v !== "")) return true;
          continue; // all values empty — keep scanning other params
        }
        return true; // presence-only: any value (including empty) counts
      }
      return false;
    }
    case "query": {
      // One named query param vs an OR set of exact values (v7). Reads the same parsed
      // multimap (req.query: Map<string,string[]>) entry.js builds; mirrors the Go matcher
      // (matcher.go kindQuery): absent => false; empty values => presence-only; else OR over
      // ALL occurrences of a repeated param (?a=1&a=2). Case-sensitive, byte-exact.
      const vals = req.query.get(m.name);
      if (!vals) return false;
      if (!m.values || m.values.length === 0) return true;
      return vals.some((got) => m.values.includes(got));
    }
    case "all": {
      // AND-conjunction of named sub-matchers, each XOR'd with its negate (v7). Mirrors the
      // Go respondTermsMatch: short-circuit on the first failing term, empty => true. Subs
      // are depth-1 (compile forbids all-of-all and response-phase subs); a missing ref is
      // failed CLOSED (false) so a corrupt IR never silently matches.
      for (const t of m.subs || []) {
        const sub = ir.matchers[t.ref];
        const got = sub ? matchOne(ir, sub, ctx) : false;
        if (got === !!t.negate) return false;
      }
      return true;
    }
  }
  return false;
}

// scopeMatches reports whether a scope matches: a nil/Always scope is
// unconditional; otherwise OR over the named + inline matchers.
function scopeMatches(ir, scope, ctx) {
  if (!scope) return true;
  if (scope.always) return true;
  for (const name of scope.names || []) {
    const m = ir.matchers[name];
    if (m && matchOne(ir, m, ctx)) return true;
  }
  for (const m of scope.inline || []) {
    if (matchOne(ir, m, ctx)) return true;
  }
  return false;
}

// cacheCredentialedMatches mirrors Go's Pipeline.cacheCredentialedMatches (D101): an OR over
// the projected `cache_credentialed` scopes. When true, caching is ORIGIN-AUTHORITATIVE for
// the request — the worker skips the credential bypass (caches under the SHARED key, forwards
// the original cookies to origin) and evalResponse applies the in-scope store precedence.
// Empty (no directive) ⇒ false (zero cost). Used by evalResponse (the precedence) and by
// entry.js (the bypass/forward decision via cacheCredentialedMatchesReq).
function cacheCredentialedMatches(ir, ctx) {
  for (const sc of ir.cacheCredentialed || []) {
    if (scopeMatches(ir, sc, ctx)) return true;
  }
  return false;
}

// cacheCredentialedMatchesReq is the request-only entrypoint the worker (entry.js) uses to
// decide whether to skip the credential bypass + forward original cookies. It builds the
// request-phase context the same way the Go server's CacheCredentialedMatches does.
export function cacheCredentialedMatchesReq(ir, req) {
  if (!ir.cacheCredentialed || ir.cacheCredentialed.length === 0) return false;
  const ctx = { req, upstream: resolveUpstream(ir, req), respHeader: null };
  return cacheCredentialedMatches(ir, ctx);
}

// ---------------------------------------------------------------------------
// Derived-token resolvers (classify / normalize / tenant) — port of
// classify.go, normalize.go, tenant.go.
// ---------------------------------------------------------------------------

function classifyResolve(ir, name, ctx) {
  const cl = ir.classifiers && ir.classifiers[name];
  if (!cl) return "";
  for (const row of cl.rows || []) {
    let all = true;
    for (const mn of row.conj || []) {
      const m = ir.matchers[mn];
      if (!m || !matchOne(ir, m, ctx)) {
        all = false;
        break;
      }
    }
    if (all) return row.value;
  }
  return cl.default || "";
}

function normalizeResolve(ir, name, req) {
  const n = ir.normalizers && ir.normalizers[name];
  if (!n) return "";
  let v = "";
  if (n.source === "header") v = headerCombined(req, n.sourceName);
  else if (n.source === "cookie") v = cookieValue(req, n.sourceName);
  else if (n.source === "query") v = queryGet(req, n.sourceName);
  const map = n.map || {};
  if (Object.prototype.hasOwnProperty.call(map, v)) return map[v];
  return n.default || "";
}

function tenantMatch(pattern, v) {
  if (pattern.startsWith("*.")) {
    const suffix = pattern.slice(1); // ".example.com"
    return v === pattern.slice(2) || v.endsWith(suffix);
  }
  return v === pattern;
}

function tenantResolve(ir, req) {
  const tr = ir.tenant;
  if (!tr) return "";
  let v;
  if (tr.fromHeader) v = headerCombined(req, tr.fromHeader).toLowerCase();
  else v = normalizeHost(req.host);
  for (const r of tr.rules || []) if (tenantMatch(r.pattern, v)) return r.name;
  return tr.default || "";
}

// ---------------------------------------------------------------------------
// {device} User-Agent classifier (port of internal/classify Classify, D70).
//
// A faithful port of classify.Classifier.Classify: an ordered first-match-wins
// substring ruleset over the lower-cased User-Agent, then folds. The IR carries the
// ruleset (ir.device); the worker classifies natively from the User-Agent header —
// no X-Cadish-Device crutch. The same UA yields the same {device} bucket as the Go
// server's pre-pass (conformance-proven).
// ---------------------------------------------------------------------------

const DEVICE_BUILTIN_DEFAULT = "desktop";

// ruleMatches mirrors classify.Rule.matches: ANY substring present (OR) AND NONE of
// the excludes present. The UA is already lower-cased; substrings/excludes are
// lower-cased by the Go projector.
function deviceRuleMatches(rule, lua) {
  let hit = false;
  for (const s of rule.substrings || []) {
    if (lua.includes(s)) {
      hit = true;
      break;
    }
  }
  if (!hit) return false;
  for (const x of rule.exclude || []) {
    if (lua.includes(x)) return false;
  }
  return true;
}

// applyDeviceFold follows the fold chain to its terminal class. A misconfigured
// CYCLE (a→b→a) is detected via a visited set and terminates DETERMINISTICALLY at
// the revisited class — a byte-for-byte port of Go's classify.applyFold (classify.go).
// The old iteration-count loop (`i <= folds.length`) did one extra step, so a 2-cycle
// returned "b" where Go returns "a" (CLS-P1); keep the two in lockstep.
function applyDeviceFold(folds, cls) {
  if (!folds || folds.length === 0) return cls;
  const map = new Map();
  for (const f of folds) map.set(f.from, f.into);
  let seen = null;
  for (;;) {
    if (!map.has(cls)) return cls;
    if (seen !== null && seen.has(cls)) return cls; // cycle: stop at the revisited class
    if (seen === null) seen = new Set();
    seen.add(cls);
    cls = map.get(cls);
  }
}

// MAX_CLASSIFY_UA_LEN mirrors Go's maxClassifyUALen (classify.go) — the device
// classifier caps the User-Agent to this many BYTES before lower-casing/matching,
// so a match token sitting past the cap is invisible to BOTH runtimes (CLS-P2).
const MAX_CLASSIFY_UA_LEN = 1024;

// capClassifyUA bounds a User-Agent to MAX_CLASSIFY_UA_LEN UTF-8 BYTES, matching
// Go's `ua[:maxClassifyUALen]` byte slice. Without this the edge would match against
// the full UA while the Go origin truncates it, so a >1KB UA with its only device
// token past byte 1024 would classify differently across the server/edge boundary
// and fork the {device} cache variant. The short-UA fast path avoids encoding on the
// hot path: <=341 UTF-16 units can be at most 1023 UTF-8 bytes (<=3 bytes/unit).
function capClassifyUA(ua) {
  if (ua.length <= 341) return ua;
  const bytes = new TextEncoder().encode(ua);
  if (bytes.length <= MAX_CLASSIFY_UA_LEN) return ua;
  return new TextDecoder().decode(bytes.subarray(0, MAX_CLASSIFY_UA_LEN));
}

// classifyDevice resolves the {device} bucket for a request from the IR's device
// ruleset and the request's User-Agent. With no ruleset (the IR omits it because the
// site does not key on {device}) it returns "" — the token is then a constant empty
// string, exactly as the Go side renders req.Device when the pre-pass did not run.
function classifyDevice(ir, req) {
  const dc = ir.device;
  if (!dc) return "";
  const ua = headerGet(req, "User-Agent");
  let cls = dc.default || DEVICE_BUILTIN_DEFAULT;
  if (ua !== "") {
    const lua = capClassifyUA(ua).toLowerCase();
    for (const r of dc.rules || []) {
      if (deviceRuleMatches(r, lua)) {
        cls = r.class;
        break;
      }
    }
  }
  return applyDeviceFold(dc.folds, cls);
}

// ---------------------------------------------------------------------------
// Canonical query rendering (port of cachekey.go writeCanonicalQuery) +
// Go url.QueryEscape.
// ---------------------------------------------------------------------------

const utf8 = new TextEncoder();

// utf8ByteCompare orders two strings by their UTF-8 byte sequences — the SAME order Go's
// sort.Strings uses (Go compares strings byte-wise over their UTF-8 encoding). JS's default
// Array.sort orders by UTF-16 code UNIT, which DIVERGES for supplementary-plane (astral)
// characters: a surrogate (0xD800–0xDFFF) sorts before a BMP char like U+E000 under UTF-16,
// but its UTF-8 bytes (0xF0…) sort AFTER U+E000's (0xEE…) — so the same request would canonicalize
// its query to a DIFFERENT cache key on Go vs JS (collision/fragmentation, R22). Encoding both
// and comparing byte-by-byte keeps the edge query canonicalization byte-identical to the server.
function utf8ByteCompare(a, b) {
  if (a === b) return 0;
  const ba = utf8.encode(a);
  const bb = utf8.encode(b);
  const n = ba.length < bb.length ? ba.length : bb.length;
  for (let i = 0; i < n; i++) {
    if (ba[i] !== bb[i]) return ba[i] - bb[i];
  }
  return ba.length - bb.length;
}

// goQueryEscape mirrors Go's url.QueryEscape (encodeQueryComponent): unreserved
// bytes [A-Za-z0-9-_.~] pass through, space becomes '+', everything else is %XX
// (upper-case hex), byte-wise over the UTF-8 encoding.
function goQueryEscape(s) {
  let out = "";
  for (const b of utf8.encode(s)) {
    if (
      (b >= 0x41 && b <= 0x5a) || // A-Z
      (b >= 0x61 && b <= 0x7a) || // a-z
      (b >= 0x30 && b <= 0x39) || // 0-9
      b === 0x2d || // -
      b === 0x2e || // .
      b === 0x5f || // _
      b === 0x7e // ~
    ) {
      out += String.fromCharCode(b);
    } else if (b === 0x20) {
      out += "+";
    } else {
      out += "%" + b.toString(16).toUpperCase().padStart(2, "0");
    }
  }
  return out;
}

// canonicalQuery renders the query with keys+values sorted, each escaped, exactly
// like the Go {query}/{url}/{query_allow}/{query_strip} tokens. allow (an array of
// name patterns) keeps only matching params; deny (an array of name patterns) drops
// every matching param; a null allow & deny keeps every param. allow and deny are
// mutually exclusive (compile rejects both), so at most one is set. prefix emits a
// leading '?' iff at least one pair is written.
function canonicalQuery(req, prefix, allow, deny) {
  if (req.query.size === 0) return "";
  const keys = [];
  for (const k of req.query.keys()) {
    if (allow && !nameGlobMatch(allow, k)) continue;
    if (deny && nameGlobMatch(deny, k)) continue;
    keys.push(k);
  }
  keys.sort(utf8ByteCompare); // UTF-8 byte order, matching Go's sort.Strings (R22)
  let out = "";
  let first = true;
  for (const k of keys) {
    const vals = (req.query.get(k) || []).slice().sort(utf8ByteCompare);
    const ek = goQueryEscape(k);
    for (const v of vals) {
      if (first && prefix) out += "?";
      if (!first) out += "&";
      first = false;
      out += ek + "=" + goQueryEscape(v);
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// Cache key (port of cachekey.go buildKey/writeToken).
// ---------------------------------------------------------------------------

const KEY_SEP = "\x1f";
const DEFAULT_KEY_TOKENS = [{ kind: "method" }, { kind: "host" }, { kind: "path" }];

// selectKeyTokens picks the cache-key recipe for a request: the first recipe whose
// selector matches (first-match-wins, source order), mirroring pipeline.selectKeyTokens.
// With no recipes (a single-recipe v1-shaped IR) it returns ir.key.tokens. Falls back
// to the built-in default tokens when nothing applies, exactly like the Go buildKey.
function selectKeyTokens(ir, ctx) {
  const recipes = (ir.key && ir.key.recipes) || [];
  for (const rc of recipes) {
    if (scopeMatches(ir, rc.selector, ctx)) return rc.tokens || [];
  }
  // No scoped recipes (or none matched — selectKeyTokens returns nil in Go, and
  // buildKey then uses the built-in default). The catch-all is always present as a
  // recipe when recipes are projected, so reaching here means recipes is empty: use
  // the flat tokens (the v1 shape / a site with no cache_key → default tokens).
  return (ir.key && ir.key.tokens) || [];
}

// resolvedKeyTokens returns the cache-key recipe SELECTED for ctx.req: the selection
// captured by evalRequest (computed on the PRE-derives_from-strip request) when present,
// else a fresh selectKeyTokens for callers that run before/without evalRequest. Reusing the
// captured selection is the Finding 1 (round-3) safety fix and mirrors Go's resolvedKeyTokens:
// the cache key, the cookie-coverage check, and the Vary check all reference the recipe that
// BUILT the key, so a derives_from cookie stripped AFTER evalRequest can never flip the
// selection to a different recipe than the one that built the stored key (a cross-user /
// cross-variant leak). The returned tokens may be empty; callers apply the DEFAULT_KEY_TOKENS
// fallback exactly as for a fresh selectKeyTokens result.
function resolvedKeyTokens(ir, ctx) {
  if (ctx.req && ctx.req._selKey !== undefined) return ctx.req._selKey;
  return selectKeyTokens(ir, ctx);
}

// keyHeaderNamesForTokens returns the lower-cased request header names a token list keys on
// (only `header:NAME` tokens). Mirrors Go's keyHeaderNamesForTokens. Used to judge Vary
// coverage against the SELECTED recipe — not the global union of every recipe's headers.
function keyHeaderNamesForTokens(tokens) {
  const names = [];
  for (const t of tokens || []) {
    if (t.kind === "header" && t.arg) names.push(String(t.arg).toLowerCase());
  }
  return names;
}

// keyCoversAllCookies reports whether a token list isolates EVERY cookie a request
// carries: either a whole-`header:Cookie` token, or a `cookie:NAME` token for each name.
// Mirrors Go's keyCoversAllCookies — the name-aware coverage that the credential bypass uses.
// `cookies` is the parsed request cookies ([{name, value}] in header order, ALL occurrences)
// so the same-value duplicate rule below sees every occurrence's value. forwardCovered (a
// Set) names cookies a `derives_from … forward` axis SELECTED for this request keys via
// {TOKEN}; such a cookie is covered HERE even with no raw cookie:NAME token.
//
// Duplicate occurrences (fail-closed except the one proven-safe case, matching Go):
//   - RAW cookie:NAME-keyed, sent >1 → NOT covered (the token keys the FIRST value while the
//     origin sees all → genuine collision risk).
//   - FORWARD-covered ONLY, sent >1 → covered IFF every occurrence is byte-identical (the
//     key is a DERIVED axis, occurrence-independent, and the origin sees N identical values
//     → no divergence). Differing occurrences → ambiguous → bypass.
//   - BOTH raw-keyed AND forward-covered, sent >1 → raw-keyed rule WINS → bypass.
function keyCoversAllCookies(tokens, cookies, forwardCovered) {
  const keyed = new Set();
  for (const t of tokens || []) {
    if (t.kind === "header" && String(t.arg).toLowerCase() === "cookie") return true;
    if (t.kind === "cookie") keyed.add(t.arg);
  }
  if (!cookies || cookies.length === 0) return false;
  // Group all occurrence VALUES per name (header order), so the same-value duplicate test
  // below compares every occurrence — not just the first.
  const values = new Map();
  for (const c of cookies) {
    if (!values.has(c.name)) values.set(c.name, []);
    values.get(c.name).push(c.value);
  }
  for (const [n, vals] of values) {
    const isKeyed = keyed.has(n);
    if (!isKeyed && !(forwardCovered && forwardCovered.has(n))) return false;
    if (vals.length <= 1) continue; // single occurrence → covered
    if (isKeyed) return false; // raw value enters the key (first occ only) → bypass
    // Forward-covered only: safe iff every occurrence is byte-identical.
    if (!vals.every((v) => v === vals[0])) return false;
  }
  return true;
}

// selectedKeyCoversAllCookies reports whether the recipe SELECTED for this request keys every
// cookie the request carries. Used by the edge worker's credential decision under cookie_allow:
// an allow-listed-but-unkeyed cookie must still bypass the shared edge cache (a kept cookie is
// only safe to cache if the key isolates it — mirrors the server's BypassForCredentials). A
// `derives_from … forward` cookie keyed via {TOKEN} (under the same recipe gate) counts as
// covered, so forward traffic caches while any OTHER kept-but-unkeyed cookie still bypasses.
export function selectedKeyCoversAllCookies(ir, req) {
  const ctx = { req, upstream: resolveUpstream(ir, req), respHeader: null };
  // resolvedKeyTokens reuses the recipe evalRequest captured (Finding 1) — NOT a fresh
  // re-selection on the now-derives_from-stripped request, which could pick a different
  // recipe than the stored key's and validate coverage against the wrong key (a leak).
  let tokens = resolvedKeyTokens(ir, ctx);
  if (!tokens || tokens.length === 0) tokens = DEFAULT_KEY_TOKENS;
  const cookies = parseCookies(req); // [{name, value}] — ALL occurrences, for the dup rule
  const fwd = selectedDerivedForwardCookies(ir, req);
  return keyCoversAllCookies(tokens, cookies, fwd.length ? new Set(fwd) : null);
}

function buildKey(ir, req, ctx) {
  // Select the recipe AND capture its SOURCE-ORDER INDEX (F1 discriminator). Mirrors Go's
  // selectKeyRecipe: first-match-wins over ir.key.recipes (projected in source order, one per
  // keyRule), falling back to ir.key.tokens (the v1 flat shape / a no-cache_key default).
  const recipes = (ir.key && ir.key.recipes) || [];
  let selected = null;
  let recipeIdx = -1;
  for (let i = 0; i < recipes.length; i++) {
    if (scopeMatches(ir, recipes[i].selector, ctx)) {
      selected = recipes[i].tokens || [];
      recipeIdx = i;
      break;
    }
  }
  if (selected === null) selected = (ir.key && ir.key.tokens) || [];
  // Capture the SELECTED recipe on the request (Finding 1): the authoritative selection,
  // computed on the PRE-derives_from-strip request, that the later credential-coverage and
  // Vary gates reuse via resolvedKeyTokens — so they judge the recipe that BUILT the key,
  // never a fresh re-selection on the post-strip request. Mirrors Go's Request.selKey.
  if (req) req._selKey = selected;
  const tokens = selected && selected.length ? selected : DEFAULT_KEY_TOKENS;
  const parts = [];
  for (const t of tokens) parts.push(renderToken(ir, t, req, ctx));
  const raw = parts.join(KEY_SEP);
  // Discriminator (F1): prefix the selected recipe's index when the site is SCOPED (>1
  // recipe) and the render is NON-EMPTY. An empty render keeps the no-key semantics (header
  // omitted, not cached under a key). Mirrors Go's pipeline.discriminateKey byte-for-byte.
  if (raw === "" || recipes.length <= 1 || recipeIdx < 0) return raw;
  return String(recipeIdx) + KEY_SEP + raw;
}

// selectedDerivedStripCookies returns the sorted request cookies the ACTIVE
// `derives_from` axes consume for this request — the cookies declared by every classify
// {TOKEN} present in the SELECTED cache_key recipe. These are read to derive + key, then
// stripped from the request before the credential bypass + origin fetch (Varnish's
// `unset req.http.Cookie`). A faithful port of pipeline.SelectedDerivedStripCookies, so
// Go and JS strip the identical set. Empty when no derives_from token is in the recipe.
export function selectedDerivedStripCookies(ir, req) {
  if (!ir.classifiers) return [];
  const ctx = { req, upstream: resolveUpstream(ir, req), respHeader: null };
  // Finding 1: reuse the recipe evalRequest captured (resolvedKeyTokens), NOT a fresh
  // selectKeyTokens on the (possibly already derives_from-stripped) request — a fresh
  // re-selection could pick a DIFFERENT recipe than the one that built the key, so the
  // strip set would be computed against the wrong recipe. Mirrors Go's
  // SelectedDerivedStripCookies, which uses resolvedKeyTokens (pipeline.go ~417). Before
  // evalRequest (_selKey undefined) this falls back to selectKeyTokens, identical.
  let tokens = resolvedKeyTokens(ir, ctx);
  if (!tokens || tokens.length === 0) tokens = DEFAULT_KEY_TOKENS;
  const seen = new Set();
  const out = [];
  for (const t of tokens) {
    if (t.kind !== "classify") continue;
    const cl = ir.classifiers[t.ref];
    if (!cl || !cl.derivesFrom) continue;
    const fwd = new Set(cl.derivesForward || []);
    for (const c of cl.derivesFrom) {
      // A `forward` (alias `keep`) cookie is NOT stripped — it is forwarded to origin and
      // covered by {TOKEN}. Only strip-mode cookies leave here (mirrors Go).
      if (fwd.has(c)) continue;
      if (!seen.has(c)) {
        seen.add(c);
        out.push(c);
      }
    }
  }
  out.sort();
  return out;
}

// selectedDerivedForwardCookies returns the sorted request cookies the ACTIVE
// `derives_from … forward` axes FORWARD to origin for this request — the forward-mode
// cookies declared by every classify {TOKEN} present in the SELECTED cache_key recipe.
// These are read to derive + key but, unlike strip-mode cookies, are KEPT in the request
// (forwarded to origin) and treated as COVERED by {TOKEN} in the credential bypass. A
// faithful port of pipeline.SelectedDerivedForwardCookies. Empty when no forward axis is in
// the selected recipe — so a forward cookie whose axis is NOT selected is never covered.
export function selectedDerivedForwardCookies(ir, req) {
  if (!ir.classifiers) return [];
  const ctx = { req, upstream: resolveUpstream(ir, req), respHeader: null };
  // Finding 1 (SAFETY): use the recipe evalRequest captured (resolvedKeyTokens), NOT a
  // fresh selectKeyTokens. The credential gate (selectedKeyCoversAllCookies) calls this
  // on the POST-strip request; a fresh re-selection there could pick a DIFFERENT recipe
  // than the one that BUILT the key, marking a forward cookie "covered" under the wrong
  // recipe and letting the edge cache an F-personalized origin body under a key lacking
  // F's axis (cross-user leak). resolvedKeyTokens reuses the EvalRequest-captured _selKey
  // so JS matches Go's SelectedDerivedForwardCookies (pipeline.go:458). Pre-evalRequest
  // (_selKey undefined) it falls back to selectKeyTokens, identical.
  let tokens = resolvedKeyTokens(ir, ctx);
  if (!tokens || tokens.length === 0) tokens = DEFAULT_KEY_TOKENS;
  const seen = new Set();
  const out = [];
  for (const t of tokens) {
    if (t.kind !== "classify") continue;
    const cl = ir.classifiers[t.ref];
    if (!cl || !cl.derivesForward) continue;
    for (const c of cl.derivesForward) {
      if (!seen.has(c)) {
        seen.add(c);
        out.push(c);
      }
    }
  }
  out.sort();
  return out;
}

// sanitizeKeyValue removes the 0x1f key SEPARATOR byte from a request-derived token
// value so two different (value, value) splits cannot collide on the same key (WB-S1),
// mirroring Go's writeKeyValue. The byte is an illegitimate control char in a
// path/header/cookie value, so dropping it is safe defense-in-depth.
function sanitizeKeyValue(s) {
  return s.indexOf(KEY_SEP) < 0 ? s : s.split(KEY_SEP).join("");
}

function renderToken(ir, t, req, ctx) {
  switch (t.kind) {
    case "method":
      return reqMethod(req);
    case "host":
      return normalizeHost(req.host);
    case "path":
      return sanitizeKeyValue(req.path);
    case "url":
      return sanitizeKeyValue(req.path) + canonicalQuery(req, true, null, null);
    case "query":
      return canonicalQuery(req, false, null, null);
    case "query_allow":
      return canonicalQuery(req, false, t.allow || [], null);
    case "query_strip":
      return canonicalQuery(req, false, null, t.deny || []);
    case "header":
      return sanitizeKeyValue(headerCombined(req, t.arg));
    case "cookie":
      return sanitizeKeyValue(cookieValue(req, t.arg));
    case "sticky": {
      if (t.arg) {
        const v = cookieValue(req, t.arg);
        if (v !== "") return sanitizeKeyValue(v);
      }
      return req.clientIP;
    }
    case "device":
      // Edge-native classification (D70): classify the User-Agent from the IR ruleset
      // (ir.device) — no X-Cadish-Device header crutch. req.device (an explicit input,
      // used only by the conformance harness when it pre-resolves the class) wins when
      // set, so a test can still inject a class directly; otherwise self-classify.
      if (req.device) return req.device;
      return classifyDevice(ir, req);
    case "geo":
      return req.geo;
    case "geo.continent":
      return req.geoContinent;
    case "geo.region":
      return req.geoRegion;
    case "normalize":
      return normalizeResolve(ir, t.ref, req);
    case "classify":
      return classifyResolve(ir, t.ref, ctx);
    case "tenant":
      // Request-derived resolver wins when present; else the per-site constant.
      if (ir.tenant) return tenantResolve(ir, req);
      return t.arg || "";
    case "literal":
      return t.arg || "";
  }
  return "";
}

// ---------------------------------------------------------------------------
// Cache-key debug header (port of cachekeyhash.go).
//
// A self-contained, synchronous SHA-256 so `decide()` stays sync (WebCrypto's
// crypto.subtle.digest is async-only) AND so the edge produces the IDENTICAL
// 12-hex prefix the Go server emits — crypto/sha256 over the same UTF-8 bytes.
// The conformance suite asserts the bytes match the Go reference.
// ---------------------------------------------------------------------------

const CACHE_KEY_HASH_LEN = 12;

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98,
  0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
  0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8,
  0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
  0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819,
  0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
  0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
  0xc67178f2,
]);

// utf8Bytes encodes a JS string to UTF-8 bytes (the same bytes Go's []byte(s)
// yields), so the hash input is byte-identical across the two runtimes.
function utf8Bytes(str) {
  return new TextEncoder().encode(str);
}

function rotr(x, n) {
  return (x >>> n) | (x << (32 - n));
}

// sha256Hex returns the lowercase hex SHA-256 of a JS string (UTF-8 bytes).
// Exported so the Go↔JS SHA-256 parity test (test/conformance/sha256_parity_test.go)
// can hash arbitrary long/UTF-8 keys through this hand-rolled implementation and
// compare byte-for-byte against Go's crypto/sha256 — catching any padding,
// block-boundary, or 64-bit-length bug that short cache-key fixtures never surface.
export function sha256Hex(str) {
  const msg = utf8Bytes(str);
  const len = msg.length;
  // Padded length: message + 0x80 + zeros + 8-byte big-endian bit length, to a
  // 64-byte boundary.
  const withOne = len + 1;
  const total = withOne + ((56 - (withOne % 64) + 64) % 64) + 8;
  const buf = new Uint8Array(total);
  buf.set(msg);
  buf[len] = 0x80;
  const bitLen = len * 8;
  // 64-bit length; JS bit ops are 32-bit, so split high/low. Lengths fit in 53
  // bits safely (TextEncoder output well below 2^53 bytes).
  const hi = Math.floor(bitLen / 0x100000000);
  const lo = bitLen >>> 0;
  buf[total - 8] = (hi >>> 24) & 0xff;
  buf[total - 7] = (hi >>> 16) & 0xff;
  buf[total - 6] = (hi >>> 8) & 0xff;
  buf[total - 5] = hi & 0xff;
  buf[total - 4] = (lo >>> 24) & 0xff;
  buf[total - 3] = (lo >>> 16) & 0xff;
  buf[total - 2] = (lo >>> 8) & 0xff;
  buf[total - 1] = lo & 0xff;

  let h0 = 0x6a09e667,
    h1 = 0xbb67ae85,
    h2 = 0x3c6ef372,
    h3 = 0xa54ff53a,
    h4 = 0x510e527f,
    h5 = 0x9b05688c,
    h6 = 0x1f83d9ab,
    h7 = 0x5be0cd19;

  const w = new Uint32Array(64);
  for (let off = 0; off < total; off += 64) {
    for (let i = 0; i < 16; i++) {
      const j = off + i * 4;
      w[i] = ((buf[j] << 24) | (buf[j + 1] << 16) | (buf[j + 2] << 8) | buf[j + 3]) >>> 0;
    }
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0,
      b = h1,
      c = h2,
      d = h3,
      e = h4,
      f = h5,
      g = h6,
      h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g;
      g = f;
      f = e;
      e = (d + t1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (t1 + t2) >>> 0;
    }
    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }
  const hex = (x) => (x >>> 0).toString(16).padStart(8, "0");
  return hex(h0) + hex(h1) + hex(h2) + hex(h3) + hex(h4) + hex(h5) + hex(h6) + hex(h7);
}

// cacheKeyHash returns the first 12 hex chars of sha256(rawKey) — identical to
// Go's pipeline.CacheKeyHash. An empty key yields "" (the header is omitted).
export function cacheKeyHash(rawKey) {
  if (rawKey === "") return "";
  return sha256Hex(rawKey).slice(0, CACHE_KEY_HASH_LEN);
}

// cacheKeyHeaderValue resolves the value `header +cache_key NAME [raw]` emits:
// the raw key under raw, else its 12-hex hash; "" for an empty key.
export function cacheKeyHeaderValue(rawKey, raw) {
  if (rawKey === "") return "";
  return raw ? rawKey : cacheKeyHash(rawKey);
}

// ---------------------------------------------------------------------------
// Template expansion (port of template.go expandTemplate).
// ---------------------------------------------------------------------------

// BASE_SUFFIXES is the JS half of cadish's small built-in public-suffix table — it
// MUST stay byte-for-byte in sync with pipeline/hostparts.go baseSuffixes so the
// {host.base}/{host.sub} tokens render IDENTICALLY on the Go server and at the edge
// (cross-runtime conformance). It lists MULTI-label public suffixes only; a single
// unlisted final label is treated as a one-label suffix (the PSL default rule).
const BASE_SUFFIXES = new Set([
  // ICANN multi-label ccTLD suffixes (common).
  "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk", "net.uk", "sch.uk",
  "com.au", "net.au", "org.au", "edu.au", "gov.au",
  "com.br", "net.br", "org.br",
  "com.mx", "org.mx",
  "com.cn", "net.cn", "org.cn",
  "co.jp", "ne.jp", "or.jp",
  "co.nz", "net.nz", "org.nz",
  "co.za", "org.za",
  "co.in", "co.kr", "com.tr", "com.sg", "com.hk", "com.tw",
  // Private / whitelabel suffixes (PSL "PRIVATE DOMAINS" idiom).
  "tech555.io",
]);

const MAX_SUFFIX_LABELS = 4;

// hostParts splits a host into its registrable base domain and leading subdomain
// label(s), public-suffix aware. A line-for-line port of pipeline/hostparts.go
// hostParts — keep the two in lockstep.
function hostParts(host) {
  let h = host || "";
  const ci = h.indexOf(":");
  if (ci >= 0) h = h.slice(0, ci); // strip :port defensively
  if (h.endsWith(".")) h = h.slice(0, -1); // strip a trailing root dot
  h = h.toLowerCase();
  if (h === "") return ["", ""];
  const labels = h.split(".");
  const n = labels.length;
  if (n <= 1) return [h, ""];
  let suffixLabels = 1;
  const maxK = n > MAX_SUFFIX_LABELS ? MAX_SUFFIX_LABELS : n;
  for (let k = maxK; k >= 2; k--) {
    if (BASE_SUFFIXES.has(labels.slice(n - k).join("."))) {
      suffixLabels = k;
      break;
    }
  }
  const baseStart = n - suffixLabels - 1;
  if (baseStart < 0) return [h, ""];
  const base = labels.slice(baseStart).join(".");
  const sub = baseStart > 0 ? labels.slice(0, baseStart).join(".") : "";
  return [base, sub];
}

function templateNamed(env, name, classifyFn) {
  switch (name) {
    case "host":
      return [env.host, true];
    case "host.base":
      // Registrable base domain of {host} (es.nudity.tv -> nudity.tv). env.host is the
      // VALIDATED redirect host on the redirect path (open-redirect parity, F12).
      return [hostParts(env.host)[0], true];
    case "host.sub":
      // Leading subdomain label(s) below the registrable domain (es/www/pt), empty for
      // a bare base host.
      return [hostParts(env.host)[1], true];
    case "path":
      return [env.path, true];
    case "query":
      return [env.query, true];
    case "uri":
      return [env.query === "" ? env.path : env.path + "?" + env.query, true];
    case "client_ip":
      return [env.clientIP || "", true];
    case "geo":
      return [env.geo || "", true];
    case "geo.continent":
      return [env.geoContinent || "", true];
    case "geo.region":
      return [env.geoRegion || "", true];
    case "device":
      // {device} echoes the resolved device bucket (desktop/mobile/tablet/bot).
      // env.device is pre-computed in headerTemplateEnv / evalRedirect env so this
      // mirrors Go's TemplateEnv.Device: consumed (ok=true) even when empty.
      return [env.device || "", true];
    case "proto":
    case "scheme":
      // {proto}/{scheme}: "https" when the original request reached the edge over
      // TLS, else "http" (mirrors Go template.go). The header, cache_key AND redirect
      // envs all populate env.scheme from req.scheme, so this reflects TLS on every
      // path; it falls back to "http" only when scheme is genuinely unset.
      return [env.scheme === "https" ? "https" : "http", true];
  }
  if (name.startsWith("query.") && name.length > 6) {
    // {query.NAME}: first decoded value of query param NAME, or "" when absent.
    // env.queryParams is the request's Map<string,string[]> (from newRequest /
    // buildIReq). An absent key or a null queryParams yields "" (consumed, not
    // kept verbatim) — mirrors Go's url.Values.Get semantics.
    const vals = env.queryParams && env.queryParams.get(name.slice(6));
    return [vals && vals.length ? vals[0] : "", true];
  }
  if (name.startsWith("http.") && name.length > 5) {
    if (!env.header) return ["", true];
    return [headerGetFromMap(env.header, name.slice(5)), true];
  }
  if (name.startsWith("classify.") && name.length > 9) {
    return classifyFn ? classifyFn(name.slice(9)) : ["", false];
  }
  return ["", false];
}

function headerGetFromMap(headerMap, name) {
  const v = headerMap.get(canonicalHeaderKey(name));
  return v && v.length ? v[0] : "";
}

// REDIRECT_SCHEME_PREFIX mirrors Go's redirectSchemePrefix (redirect.go): a leading RFC 3986
// scheme followed by its ':' separator. A SPECIAL scheme (http/https) introduces the
// authority right after the ':' regardless of slash count/direction (browsers fold '\'→'/').
const REDIRECT_SCHEME_PREFIX = /^[A-Za-z][A-Za-z0-9+.-]*:/;

// locationAuthority extracts the AUTHORITY span (host[:port], INCLUDING any leading userinfo
// before an '@') of a CONCRETE, already-expanded Location — a faithful port of Go's
// redirectAuthorityRest + locationAuthority (redirect.go). It folds '\'→'/', trims all leading
// slashes after the scheme/`//` boundary, and returns the substring up to the first '/', '?'
// or '#' (or the whole remainder). A relative result (no scheme, no leading "//") has no
// authority → ["", false]. Keeping the full span (userinfo included) makes
// `nudity.tv@evil.example.com` compare UNEQUAL to the reference `nudity.tv`.
function locationAuthority(s) {
  let rest;
  const m = REDIRECT_SCHEME_PREFIX.exec(s);
  if (m) {
    rest = s.slice(m[0].length).replace(/\\/g, "/").replace(/^\/+/, "");
  } else {
    const norm = s.replace(/\\/g, "/");
    if (!norm.startsWith("//")) return ["", false];
    rest = norm.replace(/^\/+/, "");
  }
  const j = rest.search(/[/?#]/);
  if (j >= 0) return [rest.slice(0, j), true];
  return [rest, true];
}

// normalizeRedirectLocation reduces an expanded Location to EXACTLY the bytes the HTTP layer
// puts on the wire — a byte-identical port of Go's normalizeRedirectLocation (redirect.go).
// The Fetch API `Headers.set`/response serialization trims leading/trailing optional
// whitespace (OWS), and user agents IGNORE control bytes embedded in a URL, so a Location
// like "  //evil.example.com/" (leading OWS) or one carrying an embedded TAB/CR/LF would
// report NO authority to a naive inspector yet navigate off-origin once those bytes are
// stripped (an embedded CR/LF is also a header-splitting vector). We (1) remove every byte a
// UA ignores or that mangles a header — TAB, LF, CR, FF, NUL — anywhere, then (2) trim EVERY
// leading/trailing byte <= 0x20 (ASCII space + the whole C0 control range). Step (2) matters:
// per the WHATWG URL spec a UA strips ALL leading C0-control-or-space before parsing, so a
// leading "\x0b" (vertical tab, or any 0x01-0x08/0x0B/0x0E-0x1F) would otherwise survive and
// let the authority check be skipped while the UA still resolves off-origin. Byte-identical
// port of Go's normalizeRedirectLocation (redirect.go) — keep the two in lockstep.
function normalizeRedirectLocation(s) {
  return s.replace(/[\t\n\r\f\x00]/g, "").replace(/^[\x00-\x20]+/, "").replace(/[\x00-\x20]+$/, "");
}

function expandTemplate(tmpl, env, classifyFn) {
  if (!tmpl) return "";
  if (!/[{$]/.test(tmpl)) return tmpl;
  let out = "";
  let i = 0;
  while (i < tmpl.length) {
    const c = tmpl[i];
    if (c === "{") {
      const end = tmpl.indexOf("}", i);
      if (end < 0) {
        out += tmpl.slice(i);
        break;
      }
      const name = tmpl.slice(i + 1, end);
      const [v, ok] = templateNamed(env, name, classifyFn);
      if (ok) out += v;
      else out += tmpl.slice(i, end + 1);
      i = end + 1;
    } else if (c === "$") {
      if (i + 1 >= tmpl.length) {
        out += "$";
        i++;
        continue;
      }
      const n = tmpl[i + 1];
      if (n === "$") {
        out += "$";
        i += 2;
        continue;
      }
      if (n >= "0" && n <= "9") {
        const idx = n.charCodeAt(0) - 48;
        if (env.capture && idx < env.capture.length && env.capture[idx] != null) {
          out += env.capture[idx];
        }
        i += 2;
        continue;
      }
      out += "$";
      i++;
    } else {
      out += c;
      i++;
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// Header op application (port of pipeline.go applyHeaderRules).
// ---------------------------------------------------------------------------

function cacheStatusToken(cacheStatus) {
  if (cacheStatus === "HIT") return "HIT";
  if (cacheStatus === "HIT-STALE") return "HIT-STALE";
  return "MISS";
}

// headerTemplateEnv builds the value-resolution env from `vreq` — the VALUE-context
// request, which for a request-phase header is the MASKED request (unkeyed class fields
// blanked) so neither a raw class token nor a class-derived {device} forwards an unkeyed
// class to origin (F-A1). Scope matching uses the real request elsewhere.
function headerTemplateEnv(ir, vreq) {
  return {
    host: normalizeHost(vreq.host),
    path: vreq.path,
    query: canonicalQuery(vreq, false, null),
    queryParams: vreq.query, // Map<name,string[]> for {query.NAME}
    header: vreq.header,
    clientIP: vreq.clientIP,
    geo: vreq.geo,
    geoContinent: vreq.geoContinent,
    geoRegion: vreq.geoRegion,
    // {device}: a masked value-request carries the ALREADY-resolved bucket (real class
    // when keyed, "" when unkeyed — _deviceResolved), so we must NOT re-classify it (that
    // would turn a deliberately-blanked "" back into a UA classification). Otherwise
    // resolve the bucket: explicit vreq.device wins, else native UA classification.
    device: vreq._deviceResolved ? (vreq.device || "") : (vreq.device || classifyDevice(ir, vreq)),
    scheme: vreq.scheme,
    capture: null,
  };
}

// maskedValueRequest returns the request to RESOLVE request-phase header values against:
// a copy of ctx.req whose class fields (device/geo*) are blanked unless the SELECTED
// cache-key recipe varies on them (ISO-1/ISO-2 edge twin of pipeline.maskedValueContext).
// Returns ctx.req unchanged when the recipe keys on every class the request could forward.
function maskedValueRequest(ir, ctx, selectedToks) {
  let device = false, geo = false, geoContinent = false, geoRegion = false;
  for (const t of selectedToks || []) {
    if (t.kind === "device") device = true;
    else if (t.kind === "geo") geo = true;
    else if (t.kind === "geo.continent") geoContinent = true;
    else if (t.kind === "geo.region") geoRegion = true;
  }
  if (device && geo && geoContinent && geoRegion) return ctx.req;
  const mreq = { ...ctx.req };
  // Resolve the device bucket ONCE from the REAL request, then keep it only when the
  // selected recipe keys on device (mirrors Go, where req.Device is the pre-resolved
  // bucket that masking blanks). _deviceResolved tells headerTemplateEnv not to
  // re-classify (which would resurrect an unkeyed class from the UA).
  mreq.device = device ? (ctx.req.device || classifyDevice(ir, ctx.req)) : "";
  mreq._deviceResolved = true;
  if (!geo) mreq.geo = "";
  if (!geoContinent) mreq.geoContinent = "";
  if (!geoRegion) mreq.geoRegion = "";
  return mreq;
}

function applyHeaderRules(ir, rules, ctx, valReq, cacheStatus, resolveStatus) {
  const ops = [];
  let env = null;
  // valCtx resolves VALUES against the (request-phase: masked) request, so a class-derived
  // {classify.NAME} buckets on the blanked class fields too. Scope matching uses ctx.
  const valCtx = valReq === ctx.req ? ctx : { req: valReq, upstream: ctx.upstream, respHeader: ctx.respHeader };
  const classifyFn = (name) => {
    if (!ir.classifiers || !ir.classifiers[name]) return ["", false];
    return [classifyResolve(ir, name, valCtx), true];
  };
  for (const r of rules || []) {
    if (!scopeMatches(ir, r.scope, ctx)) continue;
    for (const op of r.ops || []) {
      if (op.op === "cache_status") {
        if (resolveStatus) ops.push({ op: "set", name: op.name, value: cacheStatusToken(cacheStatus) });
        continue;
      }
      if (op.op === "cache_key") {
        // The cache key is the request-built key, not resolvable from a header op's
        // value here. It is surfaced on the deliver decision (cacheKeyHeader/
        // cacheKeyRaw) and materialized from the built key — never emitted as an op.
        continue;
      }
      if (op.op === "cache_age") {
        // The object age is derived from the storedAt timestamp at delivery time,
        // not from the header op value. It is surfaced on the deliver decision
        // (cacheAgeHeader) and materialized from now − storedAt in entry.js.
        continue;
      }
      if (op.op === "cache_ttl_remaining") {
        // The remaining fresh TTL is derived from storedAt + ttlMs at delivery time,
        // not from the header op value. It is surfaced on the deliver decision
        // (cacheTtlRemainingHeader) and materialized in entry.js.
        continue;
      }
      let value = op.value || "";
      if (op.valueIsTmpl) {
        if (!env) env = headerTemplateEnv(ir, valReq);
        value = expandTemplate(value, env, classifyFn);
      }
      ops.push({ op: op.op, name: op.name, value });
    }
  }
  return ops;
}

// ---------------------------------------------------------------------------
// Upstream routing (port of pipeline.go resolveUpstream).
// ---------------------------------------------------------------------------

function resolveUpstream(ir, req) {
  const routes = (ir.recv && ir.recv.route) || [];
  const def = (ir.upstream && ir.upstream.to) || "";
  if (routes.length === 0) return def;
  // Per-request memo (CAD-55 perf): resolveUpstream runs the full O(routes×matchers) walk and
  // is invoked ~10×/request (every phase + every selected-key helper rebuilds ctx.upstream via
  // it). Its ONLY input is `req`, and across a request's lifetime entry.handle mutates just one
  // request field — the Cookie header (cookie_allow filter + COOKIE-NORM strip). So a memo keyed
  // on the current raw Cookie value is invalidated precisely when a route condition could see a
  // different value, preserving Go's per-phase recompute semantics (Go does NOT memoize this) at
  // one walk per distinct cookie state. resolveUpstream is only ever called on the real phase
  // request (never a masked/blanked clone), so device/geo masking cannot desync the memo.
  // LOAD-BEARING INVARIANT (shared with parseCookies): the Cookie header is the ONLY request
  // field entry.handle mutates mid-decide, so keying on it is sufficient. A future feature that
  // mutates path/query/host or other headers mid-request makes this memo stale — invalidate or
  // remove it FIRST.
  let cookieKey;
  if (req) {
    const ck = req.header.get(canonicalHeaderKey("Cookie"));
    cookieKey = ck && ck.length ? (ck.length === 1 ? ck[0] : ck.join("; ")) : "";
    if (req._upstream !== undefined && req._upstreamCookie === cookieKey) return req._upstream;
  }
  // Route conditions evaluate with an empty upstream.
  const ctx = { req, upstream: "", respHeader: null };
  let up = def;
  for (const r of routes) {
    if (scopeMatches(ir, r.scope, ctx)) {
      up = r.upstream;
      break;
    }
  }
  if (req) {
    req._upstream = up;
    req._upstreamCookie = cookieKey;
  }
  return up;
}

// ---------------------------------------------------------------------------
// The three phases (port of EvalRequest / EvalResponse / EvalDeliver).
// ---------------------------------------------------------------------------

export function evalRequest(ir, req) {
  const upstream = resolveUpstream(ir, req);
  const ctx = { req, upstream, respHeader: null };
  const dec = {
    pass: false,
    synthetic: null,
    redirect: null,
    upstream,
    cacheKey: "",
    purge: null,
    reqHeaderOps: [],
  };

  // respond short-circuits.
  for (const r of (ir.recv && ir.recv.respond) || []) {
    if (req.path === r.path) {
      dec.synthetic = { status: r.status, body: r.body };
      // headers: the `{ header … }` block ops (CAD-3, additive v9 field). Included
      // in the decision so entry.js applies them to the synthetic Response and the
      // conformance suite asserts Go == JS. Omitted when absent so a block-less
      // respond decision stays byte-identical to the pre-block golden.
      const ops = shortCircuitHeaderOps(r.headers);
      if (ops) dec.synthetic.headers = ops;
      return dec;
    }
  }
  // redirect short-circuits.
  for (const r of (ir.recv && ir.recv.redirect) || []) {
    const rdr = evalRedirect(ir, r, ctx);
    if (rdr) {
      dec.redirect = rdr;
      return dec;
    }
  }
  // purge is delegated at the edge (IR carries none); nothing to do.

  // pass: first matching rule wins.
  for (const sc of (ir.recv && ir.recv.pass) || []) {
    if (scopeMatches(ir, sc, ctx)) {
      dec.pass = true;
      break;
    }
  }
  // Select the cache-key recipe FIRST so request-phase header values are masked against
  // the class tokens THIS request's key varies on (the selected recipe, not a union) —
  // ISO-1. The masked request also neutralizes a class-derived {classify.NAME} (ISO-2).
  const selectedToks = selectKeyTokens(ir, ctx);
  const valReq = maskedValueRequest(ir, ctx, selectedToks);
  dec.reqHeaderOps = applyHeaderRules(ir, (ir.recv && ir.recv.headerReq) || [], ctx, valReq, "MISS", false);
  dec.cacheKey = buildKey(ir, req, ctx);
  return dec;
}

// trustedHostMatch mirrors Go's hostSet.Match (glob.go) for the redirect
// trusted-host allowlist: an exact (already lower-cased) host, OR a `*.suffix`
// wildcard via HasSuffix on ".suffix". UNLIKE matchHostPattern (used by the `host`
// matcher), a `*.suffix` here does NOT trust the bare apex — exactly as the server's
// hostSet, which stores only the ".suffix" suffix and matches with HasSuffix.
function trustedHostMatch(patterns, host) {
  host = normalizeHost(host);
  for (const p of patterns || []) {
    const lp = p.toLowerCase();
    if (lp.startsWith("*.")) {
      if (host.endsWith(lp.slice(1))) return true; // ".example.com" suffix
    } else if (host === lp) {
      return true;
    }
  }
  return false;
}

// redirectHost resolves the {host} placeholder for a redirect Location safely — the
// faithful port of pipeline.Pipeline.redirectHost (open-redirect defense, F12). The
// inbound request Host is echoed ONLY when it is one of the site's trusted hosts
// (RedirectHosts: exact or `*.suffix`); otherwise the canonical host is used. When the
// site declared no address (ir.site.hosts empty ⇔ server trustedHosts == nil) there is
// no trusted identity to fall back to, so the request host is reflected as-is.
function redirectHost(ir, req) {
  const h = normalizeHost(req.host);
  const site = ir.site || {};
  const hosts = site.hosts || [];
  if (hosts.length === 0) return h; // trustedHosts == nil
  if (trustedHostMatch(site.redirectHosts, h)) return h;
  return site.canonicalHost || "";
}

function evalRedirect(ir, r, ctx) {
  const req = ctx.req;
  // Populate the request-scoped derived-token sources ({http.NAME}/{client_ip}/{geo*})
  // so they resolve in the Location, matching the Go server (redirect.go eval). CRITICAL:
  // host stays redirectHost(ir, req) — the VALIDATED redirect host — NOT normalizeHost,
  // so an attacker Host cannot be reflected (open-redirect defense, F12 parity).
  const env = {
    host: redirectHost(ir, req),
    path: req.path,
    query: canonicalQuery(req, false, null),
    queryParams: req.query, // Map<name,string[]> for {query.NAME}
    capture: null,
    header: req.header,
    clientIP: req.clientIP,
    geo: req.geo,
    geoContinent: req.geoContinent,
    geoRegion: req.geoRegion,
    // {device}: resolve the same bucket the cache key uses — mirrors Go's redirect.go
    // which sets Device: req.Device from the pre-pass result.
    device: req.device || classifyDevice(ir, req),
    // scheme backs {proto}/{scheme} in the redirect Location, mirroring the Go server
    // (redirectRule.eval populates TemplateEnv.Scheme from req.TLS). Without it a
    // `redirect … {proto}://…` over TLS would wrongly emit "http" — a Go↔edge divergence.
    scheme: req.scheme,
  };
  // Scope and regex are ANDed: the combined scope+regex form (both present) fires
  // only when the scope matches AND the regex matches the path; the scope-only and
  // regex-only forms degenerate to a single condition. Mirrors redirectRule.eval.
  if (r.scope && !scopeMatches(ir, r.scope, ctx)) return null;
  if (r.regex) {
    const m = compiledRegExp(r.regex, r.regexFlags).exec(req.path);
    if (!m) return null;
    env.capture = m;
  }
  // Live classify resolver (same as the header/cache_key path) so {classify.NAME}
  // resolves in the Location instead of expanding empty.
  const classifyFn = (name) => {
    if (!ir.classifiers || !ir.classifiers[name]) return ["", false];
    return [classifyResolve(ir, name, ctx), true];
  };
  const loc = normalizeRedirectLocation(expandTemplate(r.target, env, classifyFn));
  // Open-redirect RUNTIME defense — byte-identical to the Go server (redirect.go
  // redirectRule.eval + locationAuthority). The compile-time guard treats a $N backref and
  // literal text in the authority as safe, so `https://{host}$1$2?{query}` ships — but at
  // runtime a request like `/index.php@evil.example.com/` drives a capture into the authority,
  // making the validated {host} mere USERINFO and the attacker string the real origin (and a
  // relative target like {query.next} can expand to an absolute off-origin Location). After
  // expansion, re-derive the authority with every request-sourced input NEUTRALIZED (captures
  // + request tokens → "", validated host family + scheme KEPT). If it differs, the request
  // injected an off-origin host → SUPPRESS the redirect (return null) so the request falls
  // through to normal handling. Only computed for an absolute/protocol-relative Location.
  const [gotAuth, gotHas] = locationAuthority(loc);
  if (gotHas) {
    const refEnv = {
      ...env,
      capture: null,
      path: "",
      query: "",
      queryParams: null,
      header: null,
      clientIP: "",
      geo: "",
      geoContinent: "",
      geoRegion: "",
      device: "",
      // host + scheme are KEPT (validated host family + scheme are trusted).
    };
    const refLoc = normalizeRedirectLocation(expandTemplate(r.target, refEnv, null));
    const [refAuth, refHas] = locationAuthority(refLoc);
    if (!refHas || refAuth !== gotAuth) return null;
  }
  const result = { status: r.status, location: loc };
  // noStore: additive v7 field. When present in the IR (the `no_store` modifier),
  // include it in the decision so entry.js attaches the Cache-Control header and the
  // conformance suite can assert Go and JS agree. Omit when falsy so a plain redirect
  // decision stays byte-identical to the pre-modifier golden (mirrors Go's omitempty).
  if (r.noStore) result.noStore = true;
  // headers: the `{ header … }` block ops (CAD-3, additive v9 field) — entry.js
  // applies them AFTER Location + the no_store Cache-Control (Location itself is
  // skipped there, mirroring the Go server). Omitted when absent (golden parity).
  const ops = shortCircuitHeaderOps(r.headers);
  if (ops) result.headers = ops;
  return result;
}

// shortCircuitHeaderOps normalizes the IR's respond/redirect `{ header … }` block
// ops (CAD-3) into the decision shape ({op, name, value} with value always a
// string), mirroring the Go conformance serialization (headerOpOut: value has no
// omitempty, so a remove op carries value ""). Returns null when there are none so
// callers omit the field entirely (pre-block goldens stay byte-identical).
function shortCircuitHeaderOps(ops) {
  if (!ops || !ops.length) return null;
  return ops.map((o) => ({ op: o.op, name: o.name, value: o.value || "" }));
}

function selectorMatches(rule, status, ir, ctx) {
  // An optional RESPONSE-phase `resp_header NAME VALUE` term is ANDed in front of the
  // kind selector (mirrors Go's selector.matches): the rule applies only when the origin
  // response carries the named header value AND the selector matches. Absent for every
  // non-resp_header rule.
  if (rule.respHeader && !matchOne(ir, rule.respHeader, ctx)) return false;
  switch (rule.selKind) {
    case "status_in":
      return (rule.codes || []).includes(status);
    case "status_not_in":
      return !(rule.codes || []).includes(status);
    case "scope":
      return scopeMatches(ir, rule.scope, ctx);
    case "default":
      return true;
  }
  return false;
}

// ---------------------------------------------------------------------------
// Safe-by-default cacheability helpers (port of pipeline.go safelyShareable /
// hasUncacheableCC / varyCovered / varyStar).
// ---------------------------------------------------------------------------

// respHeaderValues returns all values for a canonical header name from the
// plain-object respHeader (name -> string | string[]).
function respHeaderValues(respHeader, name) {
  if (!respHeader) return [];
  const want = canonicalHeaderKey(name);
  const out = [];
  for (const k of Object.keys(respHeader)) {
    if (canonicalHeaderKey(k) === want) {
      const v = respHeader[k];
      if (Array.isArray(v)) out.push(...v);
      else if (v != null) out.push(v);
    }
  }
  return out;
}

// isUncacheableError mirrors Go's isUncacheableError: a 4xx/5xx that a shared cache
// must not store under a broad selector, EXCEPT the canonical negative-cacheable
// 404/410. An explicit positive `status <code>` selector still opts the status in.
function isUncacheableError(status) {
  return status >= 400 && status !== 404 && status !== 410;
}

// hasUncacheableCC mirrors Go's hasUncacheableCC: scans a single Cache-Control header
// value for a no-store / private / no-cache directive, or s-maxage=0 (a shared-cache
// freshness lifetime of 0 → revalidate before every serve → treated like no-cache).
// Token comparison is whole-name, case-insensitive, so `max-age=60` and `private-data`
// are safe; a positive s-maxage is an operator-overridable freshness hint.
function hasUncacheableCC(value) {
  for (const part of value.split(",")) {
    const p = part.trim();
    const eq = p.indexOf("=");
    const name = (eq >= 0 ? p.slice(0, eq) : p).trim().toLowerCase();
    const val = eq >= 0 ? p.slice(eq + 1).trim() : "";
    if (name === "no-store" || name === "private" || name === "no-cache") return true;
    if (name === "s-maxage" && val.replace(/"/g, "") === "0") return true;
  }
  return false;
}

// varyStar mirrors Go's varyStar: returns true if any Vary value contains "*".
function varyStar(respHeader) {
  for (const v of respHeaderValues(respHeader, "Vary")) {
    for (const part of v.split(",")) {
      if (part.trim() === "*") return true;
    }
  }
  return false;
}

// varyCovered mirrors Go's varyCovered: a Vary value is safe when every listed
// field is Accept-Encoding (handled by the encode layer) or is already included in
// the cache key (keyHeaderNames is the lower-cased set of key header names). An
// empty Vary is always safe; "*" is never safe.
function varyCovered(varyValue, keyHeaderNames) {
  for (const part of varyValue.split(",")) {
    const field = part.trim();
    if (field === "") continue;
    if (field === "*") return false;
    const lf = field.toLowerCase();
    if (lf === "accept-encoding") continue;
    if (keyHeaderNames && keyHeaderNames.includes(lf)) continue;
    return false;
  }
  return true;
}

// safelyShareable mirrors Go's safelyShareable: returns false when the response
// carries Set-Cookie, a no-store/private/no-cache Cache-Control, or a Vary not
// covered by the cache key. All three refuse caching in a shared cache.
function hasSetCookie(respHeader) {
  return respHeaderValues(respHeader, "Set-Cookie").length > 0;
}

function safelyShareable(respHeader, keyHeaderNames) {
  // (Set-Cookie is refused UNCONDITIONALLY by the caller via hasSetCookie — even under
  // cache_unsafe — so it is not re-checked here.)
  // Cache-Control: refuse on no-store / private / no-cache.
  for (const cc of respHeaderValues(respHeader, "Cache-Control")) {
    if (hasUncacheableCC(cc)) return false;
  }
  // Vary: every field must be covered by the cache key or be Accept-Encoding.
  for (const v of respHeaderValues(respHeader, "Vary")) {
    if (!varyCovered(v, keyHeaderNames)) return false;
  }
  return true;
}

// stripCookiesMatches reports whether a `strip_cookies` rule fires for this response,
// using the same scope evaluation as evalDeliver. Mirrors Go's Pipeline.stripCookiesMatches:
// a covered Set-Cookie response is dropped before store/deliver, so it is cacheable; an
// uncovered one stays refused. Keeps the Go and JS cacheability decisions in lockstep.
function stripCookiesMatches(ir, ctx) {
  for (const sc of (ir.response && ir.response.stripCookies) || []) {
    if (scopeMatches(ir, sc, ctx)) return true;
  }
  return false;
}

// resolveWindowNs mirrors the Go server's resolveGraceMaxStale for ONE window: it
// returns the literal duration (ns) unless the rule names an origin response header
// whose value parses (same parseHeaderTTL convention as the header TTL — seconds-as-int,
// non-positive rejection, one-year clamp), in which case the header value wins. An
// absent/unparseable header falls back to the literal (it does NOT make the rule fall
// through, unlike the header TTL).
function resolveWindowNs(literal, headerName, respHeader) {
  let ns = parseGoDuration(literal);
  if (headerName) {
    const hv = respHeaderValues(respHeader, headerName);
    const hns = parseHeaderTTL(hv.length ? hv[0] : "");
    if (hns > 0) ns = hns;
  }
  return ns;
}

// setGraceMaxStale writes dec.graceNs / dec.maxStaleNs for a matched TTL rule, resolving
// each window from its literal or its configured origin response header, then enforcing
// the max_stale >= grace invariant against the RESOLVED values (an effective max_stale
// below the effective grace is IGNORED — grace already serves that span). Mirrors the Go
// server's resolveGraceMaxStale so Go and JS decide identically (conformance).
function setGraceMaxStale(dec, r, respHeader) {
  const graceNs = resolveWindowNs(r.grace, r.graceFromHeader, respHeader);
  let maxStaleNs = resolveWindowNs(r.maxStale, r.maxStaleFromHeader, respHeader);
  if (maxStaleNs > 0 && maxStaleNs < graceNs) maxStaleNs = 0;
  dec.graceNs = graceNs;
  dec.maxStaleNs = maxStaleNs;
}

export function evalResponse(ir, req, status, respHeader) {
  const upstream = resolveUpstream(ir, req);
  const ctx = { req, upstream, respHeader: respHeader || null };
  const dec = { ttlNs: 0, graceNs: 0, maxStaleNs: 0, hitForMissNs: 0, storeTier: "", cacheable: false };
  // perResponseSignal mirrors Go's EvalResponse: true only when the cache_ttl rule that decided
  // cacheable derived its TTL from a PER-RESPONSE ORIGIN SIGNAL (a `from_header NAME` the origin
  // actually SENT). A STATIC operator `ttl N` (default or scoped) is NOT a per-response signal.
  // It is the SOLE gate that may authorize a cache_credentialed share — a static TTL must never
  // let a per-user body be stored under the shared key.
  let perResponseSignal = false;
  for (const r of (ir.response && ir.response.ttl) || []) {
    if (!selectorMatches(r, status, ir, ctx)) continue;
    if (r.isHFM) {
      dec.hitForMissNs = parseGoDuration(r.hitForMiss);
      break;
    }
    // SAFE BY DEFAULT (NEG-ALL, mirrors Go EvalResponse): a broad selector
    // (default/scope/status_not_in) must NOT make a transient error status storable —
    // only the canonical negative-cacheable 404/410, or a status EXPLICITLY listed by a
    // positive `status_in` selector, may cache an error. Keeps Go and JS in lockstep.
    if (isUncacheableError(status) && r.selKind !== "status_in") break;
    if (r.fromHeader) {
      // `cache_ttl from_header HEADER`: read the TTL from the named origin RESPONSE
      // header (mirror Go's headerTTL). Absent/empty/unparseable/non-positive/over-cap
      // => the rule does NOT apply, fall through to the next rule (NO break).
      const hv = respHeaderValues(respHeader, r.fromHeader);
      const ns = parseHeaderTTL(hv.length ? hv[0] : "");
      if (ns <= 0) continue;
      dec.ttlNs = ns;
      setGraceMaxStale(dec, r, respHeader);
      // Surface the from_header-family control headers this rule CONSUMES (Finding 6),
      // so entry.js removes them before store + deliver and the conformance golden
      // proves Go and JS strip the identical set. omitted when the rule sources nothing.
      if (r.stripHeaders && r.stripHeaders.length) dec.stripHeaders = r.stripHeaders;
      dec.cacheable = true;
      // The origin SENT the header — this IS a per-response origin signal (may authorize a
      // cache_credentialed share), mirroring Go's EvalResponse from_header branch.
      perResponseSignal = true;
      break;
    }
    dec.ttlNs = parseGoDuration(r.ttl);
    // grace/max_stale (D60): each either a literal or sourced from an origin response
    // header (grace_from_header/max_stale_from_header), mirroring the Go server's
    // resolveGraceMaxStale (literal fallback + resolved max_stale >= grace clamp).
    setGraceMaxStale(dec, r, respHeader);
    if (r.stripHeaders && r.stripHeaders.length) dec.stripHeaders = r.stripHeaders;
    dec.cacheable = true;
    break;
  }
  // SAFE BY DEFAULT (mirrors Go's EvalResponse): after a positive cache_ttl rule,
  // downgrade to non-cacheable when the origin response is not safely shareable —
  // Set-Cookie, a private/no-store/no-cache Cache-Control, or a Vary not covered
  // by the cache key. `Vary: *` is never cacheable, even under cache_unsafe.
  // ir.cacheUnsafe opts out of the rest (operator accepted the risk).
  if (dec.cacheable && respHeader != null) {
    // Set-Cookie is NEVER cacheable, unconditionally (not even cache_unsafe), like Vary:*
    // — UNLESS a `strip_cookies` rule covers this response, in which case the cookie is
    // dropped before store/deliver (Varnish's `unset beresp.http.Set-Cookie`), so the
    // cached representation carries no cookie. That explicit per-class opt-in is the only
    // way to cache a cookie-stamping origin; without it the Set-Cookie response is refused.
    // Vary coverage is judged against the recipe SELECTED for THIS request, NOT the global
    // union of every recipe's key headers (ir.keyHeaderNames) — mirroring the Go server
    // (keyHeaderNamesForTokens(selectKeyTokens(ctx))). A header keyed only by a DIFFERENT
    // recipe must not be treated as covered here, or the edge would cache a Vary variant the
    // server refuses and serve it cross-variant/cross-tenant. resolvedKeyTokens reuses the
    // recipe evalRequest captured (Finding 1), NOT a fresh re-selection on the post-strip
    // request — so the Vary is judged against the recipe that BUILT this request's key.
    const keyHeaders = keyHeaderNamesForTokens(resolvedKeyTokens(ir, ctx));
    // cache_credentialed (D101): in an ORIGIN-AUTHORITATIVE scope caching matches the custom VCL
    // EXACTLY — a credentialed store requires a PER-RESPONSE ORIGIN CACHE SIGNAL (perResponseSignal:
    // a `from_header` the origin SENT, or an origin max-age/s-maxage), fail-closed, and it does NOT
    // consult cache_unsafe (Guard B). The positive signal force-overrides and STRIPS Set-Cookie +
    // the weak Cache-Control/Pragma/Expires (applied by the worker's store+deliver path, mirroring
    // the server's Set-Cookie/Pragma delete + setSharedFreshness). We do NOT refuse on Set-Cookie or
    // an uncovered/`*` Vary (the signal is the operator's explicit "this is shared, drop the cookie"
    // opt-in). A STATIC operator `ttl N` (default or scoped) makes dec.cacheable true but is NOT a
    // per-response signal: it FALLS THROUGH to the normal shareability refusal — never authorizing a
    // credentialed share — so a per-user response (Set-Cookie, no X-Cache-Ttl) under a co-existing
    // `cache_ttl default ttl 60s` is refused, not leaked cross-user (mirrors Go's EvalResponse).
    const credMatches = cacheCredentialedMatches(ir, ctx);
    if (credMatches && perResponseSignal) {
      // dec.cacheable stays true; the worker strips Set-Cookie + weak headers on store+deliver.
      // credentialedStore is surfaced on the decision so the Go==JS conformance golden distinguishes
      // a per-response-signal credentialed share (true) from a static-TTL-only refusal (cacheable
      // flips false in the else-if branch). Mirrors the Go ResponseDecision.CredentialedStore field.
      dec.credentialedStore = true;
    } else if (credMatches) {
      // In a cache_credentialed scope with NO per-response signal: a STATIC `ttl N` (the in-scope
      // rule OR a co-existing `cache_ttl default ttl N`) set dec.cacheable, but a static TTL is NOT
      // authorization to share a credentialed response. The per-response signal is the SOLE storage
      // gate (fail-closed), so REFUSE UNCONDITIONALLY — even with no Set-Cookie / no Vary / no
      // uncacheable Cache-Control. Without this the edge would store a personalized in-scope 200
      // lacking X-Cache-Ttl under the SHARED key (the confirmed cross-user leak). Byte-identical to
      // the Go EvalResponse fail-closed branch.
      dec.cacheable = false;
      dec.ttlNs = 0;
      dec.graceNs = 0;
      dec.maxStaleNs = 0;
    } else {
      const setCookieBlocks = hasSetCookie(respHeader) && !stripCookiesMatches(ir, ctx);
      if (varyStar(respHeader) || setCookieBlocks || (!ir.cacheUnsafe && !safelyShareable(respHeader, keyHeaders))) {
        dec.cacheable = false;
        dec.ttlNs = 0;
        dec.graceNs = 0;
        dec.maxStaleNs = 0;
      }
    }
  }
  for (const r of (ir.response && ir.response.storage) || []) {
    if (selectorMatches(r, status, ir, ctx)) {
      dec.storeTier = r.tier;
      break;
    }
  }
  return dec;
}

export function evalDeliver(ir, req, respHeader, cacheStatus) {
  const upstream = resolveUpstream(ir, req);
  const ctx = { req, upstream, respHeader: respHeader || null };
  const headerResp = (ir.response && ir.response.headerResp) || [];
  const dec = {
    respHeaderOps: applyHeaderRules(ir, headerResp, ctx, ctx.req, cacheStatus, true),
    stripCookies: false,
    cors: null,
    cacheStatusHeader: "",
    cacheKeyHeader: "",
    cacheKeyRaw: false,
    cacheAgeHeader: "",
    cacheTtlRemainingHeader: "",
  };
  for (const r of headerResp) {
    if (!scopeMatches(ir, r.scope, ctx)) continue;
    for (const op of r.ops || []) {
      if (op.op === "cache_status") dec.cacheStatusHeader = op.name;
      if (op.op === "cache_key") {
        dec.cacheKeyHeader = op.name;
        dec.cacheKeyRaw = op.value === "raw";
      }
      if (op.op === "cache_age") dec.cacheAgeHeader = op.name;
      if (op.op === "cache_ttl_remaining") dec.cacheTtlRemainingHeader = op.name;
    }
  }
  for (const sc of (ir.response && ir.response.stripCookies) || []) {
    if (scopeMatches(ir, sc, ctx)) {
      dec.stripCookies = true;
      break;
    }
  }
  const cors = ir.response && ir.response.cors;
  if (cors && scopeMatches(ir, cors.scope, ctx)) {
    dec.cors = {
      allowAllOrigins: !!cors.allowAllOrigins,
      origins: cors.origins || [],
      methods: cors.methods || [],
      headers: cors.headers || [],
    };
  }
  // `replace` body transforms (D75): collect every rule whose scope matches this
  // response, in order. Mirrors the Go EvalDeliver transform loop. The actual body
  // substitution (size cap + Range/HEAD/encoded skip) is applied separately by
  // applyTransforms, so a transform here is only the resolved {old,new} list.
  dec.transforms = [];
  for (const tr of (ir.response && ir.response.transforms) || []) {
    if (scopeMatches(ir, tr.scope, ctx)) dec.transforms.push({ old: tr.old, new: tr.new });
  }
  return dec;
}

// applyTransforms applies the resolved `replace` rules (D75) to a body string,
// mirroring the server's deliver-phase gating (internal/server/transform.go +
// handler.go): skip Range/HEAD/already-encoded responses, apply only within the size
// cap, and pass an over-cap body through UNTRANSFORMED (the over-cap/streaming case is
// a permanent server-only non-goal). Returns { body, transformed }. The cap comes from
// the IR (response.transformMaxBytes); a missing cap means "no transforms projected".
export function applyTransforms(ir, transforms, body, { isRange = false, isHead = false, contentEncoding = "" } = {}) {
  if (body === "" || body == null) return { body: body || "", transformed: false };
  const encoded = contentEncoding !== "";
  if (!transforms || transforms.length === 0 || isRange || isHead || encoded) {
    return { body, transformed: false };
  }
  const cap = (ir.response && ir.response.transformMaxBytes) || 0;
  // byteLength: the server caps on raw byte size; mirror it with the UTF-8 byte length
  // so a multibyte body crosses the cap at the same point Go does.
  if (cap > 0 && utf8ByteLength(body) > cap) {
    return { body, transformed: false }; // over-cap: pass through untransformed
  }
  let s = body;
  for (const r of transforms) {
    if (!r.old) continue;
    s = s.split(r.old).join(r.new); // literal ReplaceAll (no regex), like strings.ReplaceAll
  }
  return { body: s, transformed: true };
}

// utf8ByteLength returns the UTF-8 byte length of a string (TextEncoder is available in
// workerd and modern Node; fall back to a manual count for older runtimes).
function utf8ByteLength(s) {
  if (typeof TextEncoder !== "undefined") return new TextEncoder().encode(s).length;
  let n = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x80) n += 1;
    else if (c < 0x800) n += 2;
    else if (c >= 0xd800 && c <= 0xdbff) {
      n += 4;
      i++;
    } else n += 3;
  }
  return n;
}

// resolveOnError returns the FIRST `respond on_error` synthetic whose request-phase
// scope matches (D76), or null. Mirrors pipeline.EvalOnError: source order, first match.
export function resolveOnError(ir, req) {
  for (const oe of (ir.response && ir.response.onError) || []) {
    const ctx = { req, upstream: resolveUpstream(ir, req), respHeader: null };
    if (scopeMatches(ir, oe.scope, ctx)) {
      return { status: oe.status, body: oe.body, contentType: oe.contentType };
    }
  }
  return null;
}

// clientAcceptsEncoding reports whether a client's Accept-Encoding header accepts the given
// content-coding — a faithful port of the Go server's ClientAcceptsEncoding (handler.go).
// identity (or an empty coding) is always acceptable. A coding is accepted when listed with a
// non-zero q, or when `*` is listed with a non-zero q. An empty Accept-Encoding field-value
// is treated as identity-only, so a non-identity coding is NOT accepted: this is exact for a
// PRESENT-but-empty Accept-Encoding (RFC 9110 §12.5.3 — an empty field means only identity is
// acceptable) but the callers also map an ABSENT Accept-Encoding to "", which is STRICTER than
// RFC 9110 for that case (an absent field means ANY coding is acceptable). That fail-closed
// choice is deliberate and mirrors the Go server exactly (no Go↔JS divergence; relaxing it is
// tracked in CAD-33). Token matching is case-insensitive. The whole stored
// Content-Encoding string is passed as `coding` (mirroring the server), so a multi-coding value
// only matches a `*` and otherwise fails closed to a fresh origin negotiation.
// `acceptEncoding` must be the COMBINED field-value (all lines joined with ", ") — exactly
// what Headers.get returns in the worker and what the Go server now joins itself.
export function clientAcceptsEncoding(acceptEncoding, coding) {
  if (coding === "" || coding.toLowerCase() === "identity") return true;
  let star = false;
  for (const part of acceptEncoding.split(",")) {
    let tok = part;
    let accepted = true;
    const i = part.indexOf(";");
    if (i >= 0) {
      tok = part.slice(0, i);
      accepted = qParamAccepts(part.slice(i + 1));
    }
    tok = tok.trim();
    if (tok.toLowerCase() === coding.toLowerCase()) return accepted;
    if (tok === "*") star = accepted;
  }
  return star;
}

// qParamAccepts reports whether a member's parameter list (everything after the member's
// first ';') REFUSES the coding via q=0 — the mirror of Go's qParamAccepts (handler.go).
// Params are split on ';' and inspected individually (never an index into a case-folded
// copy applied to the original string), so `gzip;q=0;level=1` reads q as `0`, not
// `0;level=1`, and length-changing case folds (U+212A) cannot desynchronize the match.
// The FIRST q param wins; an unparseable q value fails open (accepted).
function qParamAccepts(params) {
  for (const raw of params.split(";")) {
    const p = raw.trim();
    if (p.length < 2 || (p[0] !== "q" && p[0] !== "Q") || p[1] !== "=") continue;
    const v = p.slice(2).trim();
    const f = parseQValue(v);
    return !(f !== null && f === 0);
  }
  return true;
}

// parseQValue parses v as a plain unsigned decimal qvalue: digits with at most one '.',
// at least one digit (Go parseQValue's exact grammar — no signs, exponents, hex, Inf/NaN).
// Returns the number, or null when v is not that shape (the caller fails open). The shape
// gate keeps parseFloat's lenient prefix-parsing from diverging from Go's strconv.
function parseQValue(v) {
  if (!/^([0-9]+(\.[0-9]*)?|\.[0-9]+)$/.test(v)) return null;
  return parseFloat(v);
}

// decideOutage lowers the worker's origin-failure serving precedence (D76/Fix #2),
// mirroring the server's handleOriginError ordering. `salvageable` says a stored copy is
// still within its max_stale window (the worker's cache.peek would return it);
// salvageEncoding is that copy's stored Content-Encoding ("" ⇒ identity).
// outageStatus is the status the origin RETURNED (0 ⇒ a THROWN transport failure, the
// legacy model). Precedence:
//   1. servable stale copy within max_stale (any failure shape) — BUT only when its
//      stored Content-Encoding is acceptable to THIS client's Accept-Encoding (CAD-7):
//      the cache key does not partition by encoding, so a copy this client cannot
//      decode is NOT servable and the chain falls through (the worker's peekSalvage
//      guard, mirroring the Go server's serveFromCache clientAcceptsEncoding check).
//   2. negative cache — ONLY for a RETURNED status that evalResponse marks cacheable
//      (a transport failure has no status to negatively cache): store + serve it.
//   3. the first matching on_error synthetic.
//   4. the bare outcome: forward the returned status (bareStatus) for a returned failure,
//      or 502 (bareError) for a thrown transport failure.
// Returns the neutral outage decision the conformance suite compares against Go.
export function decideOutage(ir, req, salvageable, outageStatus = 0, salvageEncoding = "") {
  // headerCombined, NOT headerGet: the worker runtime reads request.headers.get(), which
  // RFC-joins every Accept-Encoding field line with ", " — a first-line-only read here
  // diverged from the worker (and from the Go server, which now joins Values the same way).
  if (salvageable && clientAcceptsEncoding(headerCombined(req, "Accept-Encoding"), salvageEncoding)) {
    return { kind: "stale" };
  }
  // Negative caching is reachable only when the origin RETURNED a status. The Go server
  // passes the origin response headers to EvalResponse; the conformance harness models the
  // returned status via the case's origin.header, which decide() carries on req's context
  // — but evalResponse here needs the response header explicitly, so the caller threads it.
  if (outageStatus > 0) {
    const rs = evalResponse(ir, req, outageStatus, req._outageRespHeader || null);
    if (rs.cacheable) return { kind: "negativeCache", status: outageStatus };
  }
  // on_error fires on the HARD-failure path: a THROWN transport failure (status 0) or a
  // RETURNED status mapped to a *StatusError. httporigin maps to *StatusError ANY
  // non-success status EXCEPT 404/410 (negativeStatus is ONLY 404||410), so EVERY
  // returned status >= 400 that is NOT 404/410 (403, 405, 429, 5xx, …) takes the
  // hard-failure chain where on_error fires. A returned 404/410 is a Negative response
  // the worker serves directly (entry.js: salvage, else normal store/serve) and NEVER
  // consults on_error — mirroring the Go server's 404/410 path. So skip on_error ONLY
  // for a returned 404/410.
  if (outageStatus === 0 || (outageStatus >= 400 && outageStatus !== 404 && outageStatus !== 410)) {
    const oe = resolveOnError(ir, req);
    if (oe) return { kind: "onError", status: oe.status, body: oe.body, contentType: oe.contentType };
  }
  if (outageStatus > 0) return { kind: "bareStatus", status: outageStatus };
  return { kind: "bareError" };
}

// ---------------------------------------------------------------------------
// Edge cache-tier resolution (the `edge {}` block: local | distribute | skip).
// ---------------------------------------------------------------------------

// resolveEdgeTier picks the edge cache tier for a response: the first per-scope
// policy whose scope matches (evaluated against the response context, so a
// content_type/set_cookie scope works), else ir.edge.default. "local" when the
// site declares no edge block.
export function resolveEdgeTier(ir, req, respHeader) {
  const edge = ir.edge || {};
  const ctx = { req, upstream: resolveUpstream(ir, req), respHeader: respHeader || null };
  for (const pol of edge.policies || []) {
    if (scopeMatches(ir, pol.scope, ctx)) return pol.tier;
  }
  return edge.default || "local";
}

// ---------------------------------------------------------------------------
// Go duration parsing ("1m0s", "24h0m0s", "5s", "1.5s") -> nanoseconds.
// ---------------------------------------------------------------------------

const UNIT_NS = {
  ns: 1,
  us: 1e3,
  "µs": 1e3,
  "μs": 1e3,
  ms: 1e6,
  s: 1e9,
  m: 60e9,
  h: 3600e9,
};

// maxHeaderTTLNs mirrors Go's maxHeaderTTL (one year): a `cache_ttl from_header`
// value is ORIGIN-controlled, so it is capped.
const maxHeaderTTLNs = 365 * 24 * 3600 * 1e9;

// parseHeaderTTL mirrors Go's headerTTL: parse a `cache_ttl from_header HEADER`
// value into ns, returning 0 when the value is absent/empty/unparseable/non-positive
// or over the one-year cap (the caller falls through to the next rule). A bare
// (optionally signed) integer is SECONDS (Cache-Control max-age idiom); any other
// spelling is a cadish duration (300s, 5m, 1h).
function parseHeaderTTL(v) {
  v = (v || "").trim();
  if (v === "") return 0;
  if (/^[+-]?\d+$/.test(v)) {
    const n = Number(v);
    if (!Number.isFinite(n) || n <= 0) return 0;
    const ns = n * 1e9;
    return ns > maxHeaderTTLNs ? 0 : ns;
  }
  let d;
  try {
    d = parseGoDuration(v);
  } catch {
    return 0;
  }
  if (d <= 0 || d > maxHeaderTTLNs) return 0;
  return d;
}

export function parseGoDuration(s) {
  if (!s || s === "0" || s === "0s") return 0;
  let i = 0;
  let total = 0;
  let neg = false;
  if (s[0] === "+" || s[0] === "-") {
    neg = s[0] === "-";
    i = 1;
  }
  while (i < s.length) {
    let j = i;
    while (j < s.length && ((s[j] >= "0" && s[j] <= "9") || s[j] === ".")) j++;
    if (j === i) throw new Error("bad duration: " + s);
    const num = parseFloat(s.slice(i, j));
    let k = j;
    while (k < s.length && !((s[k] >= "0" && s[k] <= "9") || s[k] === ".")) k++;
    const unit = s.slice(j, k);
    const mul = UNIT_NS[unit];
    if (mul === undefined) throw new Error("unknown duration unit " + JSON.stringify(unit) + " in " + s);
    total += num * mul;
    i = k;
  }
  return Math.round(neg ? -total : total);
}

// ---------------------------------------------------------------------------
// Convenience: the full neutral decision used by the conformance suite.
// ---------------------------------------------------------------------------

// withStrippedCookies returns a shallow copy of req whose Cookie header has the named
// cookies removed — the post-derive→strip request the credential/forward gate runs on. The
// copy carries req._selKey (the recipe captured PRE-strip), so resolvedKeyTokens still
// resolves to the recipe that BUILT the key (NOT a fresh re-selection on the stripped
// request). Mirrors the server's StripDerivedCookies seam for the conformance probe.
function withStrippedCookies(req, names) {
  const header = new Map();
  for (const [k, v] of req.header) header.set(k, v.slice());
  const ck = canonicalHeaderKey("Cookie");
  const raw = header.has(ck) ? header.get(ck)[0] || "" : "";
  if (raw) {
    const drop = new Set(names);
    const kept = [];
    for (let part of raw.split(";")) {
      part = part.trim();
      if (part === "") continue;
      const eq = part.indexOf("=");
      const n = eq < 0 ? part : part.slice(0, eq).trim();
      if (!drop.has(n)) kept.push(part);
    }
    if (kept.length) header.set(ck, [kept.join("; ")]);
    else header.delete(ck);
  }
  return { ...req, header };
}

// decide runs all three phases over a plain input and returns the runtime-neutral
// decision the conformance suite compares against the Go reference. input:
//   { method, host, path, query, header, clientIP, device, geo, geoContinent,
//     geoRegion, origin: { status, header }, cacheStatus }
export function decide(ir, input) {
  if (ir.irVersion !== IR_VERSION) {
    throw new Error("IR version " + ir.irVersion + " != runtime " + IR_VERSION);
  }
  const req = newRequest(input);
  const origin = input.origin || {};
  const status = origin.status || 0;
  const respHeader = origin.header || null;
  const cacheStatus = input.cacheStatus || "MISS";
  const request = evalRequest(ir, req);
  // COOKIE-NORM derive→strip probe: surface the cookies the active derives_from axes
  // consume for this request (stripped post-key, pre-credential/origin). Present only
  // when non-empty so the golden matches Go's omitempty SelectedDerivedStripCookies.
  const derivedStrip = selectedDerivedStripCookies(ir, req);
  if (derivedStrip.length) request.derivedStrip = derivedStrip;
  // COOKIE-NORM forward probe: the cookies the active forward axes FORWARD to origin (kept,
  // covered by {TOKEN}). Present only when non-empty so the golden matches Go's omitempty
  // SelectedDerivedForwardCookies — proving Go and JS partition strip vs forward identically.
  const derivedForward = selectedDerivedForwardCookies(ir, req);
  if (derivedForward.length) request.derivedForward = derivedForward;
  // Finding-2 SEAM probe: reproduce the derive→strip seam the credential/forward gate runs
  // on. evalRequest captured the SELECTED recipe (req._selKey) on the PRE-strip request and
  // built the key; the worker (handle()) then STRIPS the active derives_from cookies and the
  // gate recomputes the strip/forward partition — which MUST still reference req._selKey
  // (resolvedKeyTokens), not re-select on the now-stripped request. Recompute on a copy of the
  // request with the strip cookies removed (selKey preserved) so the golden FLIPS if the gate
  // ever regresses to a fresh selectKeyTokens: with the strip cookie gone, a fresh re-selection
  // on a scoped config lands on a DIFFERENT recipe and the partition diverges. Without this the
  // fixture is byte-identical for the correct and buggy code and proves nothing. Mirrors the Go
  // reference's StripDerivedCookies→Selected* recompute; omitempty matches its omitted fields.
  if (derivedStrip.length) {
    const sreq = withStrippedCookies(req, derivedStrip);
    const stripPost = selectedDerivedStripCookies(ir, sreq);
    const fwdPost = selectedDerivedForwardCookies(ir, sreq);
    if (stripPost.length) request.derivedStripPostStrip = stripPost;
    if (fwdPost.length) request.derivedForwardPostStrip = fwdPost;
  }
  const deliver = evalDeliver(ir, req, respHeader, cacheStatus);
  // Materialize the `header +cache_key` emitted value from the cache key the
  // request phase built (the key is server/request-held, not in the deliver match
  // context) — the same seam the real worker uses (deliver() in entry.js). This is
  // the Go↔JS hash-parity probe: the conformance golden compares this byte-for-byte
  // against pipeline.CacheKeyHeaderValue over the Go-built key. A keyless request
  // (synthetic/redirect → cacheKey "") yields "" so the header is omitted.
  deliver.cacheKeyValue = deliver.cacheKeyHeader
    ? cacheKeyHeaderValue(request.cacheKey, deliver.cacheKeyRaw)
    : "";
  // Trim cacheAgeHeader when empty: mirrors Go's json:",omitempty" on CacheAgeHeader
  // so fixtures without +cache_age produce identical goldens to the pre-feature state
  // (the field is absent in both Go and JS output, not a diverging empty string).
  if (!deliver.cacheAgeHeader) delete deliver.cacheAgeHeader;
  // Same omitempty trim for cacheTtlRemainingHeader (mirrors Go's json:",omitempty" on
  // CacheTTLRemainingHeader): fixtures without +cache_ttl_remaining produce identical
  // goldens on both sides (field absent, not a diverging empty string).
  if (!deliver.cacheTtlRemainingHeader) delete deliver.cacheTtlRemainingHeader;
  // `replace` body transform probe (D75): apply the matched transforms to the case
  // body with the IR cap + skip gating, the Go↔JS byte-identity assertion (incl.
  // over-cap pass-through). With no body the result is ("", false), matching Go.
  const ceVals = respHeaderValues(respHeader, "Content-Encoding");
  const contentEncoding = ceVals.length ? ceVals[0] : "";
  const tres = applyTransforms(ir, deliver.transforms, input.body || "", {
    isRange: !!input.isRange,
    isHead: !!input.isHead,
    contentEncoding,
  });
  deliver.transformedBody = tres.body;
  deliver.bodyTransformed = tres.transformed;
  const out = {
    request,
    response: evalResponse(ir, req, status, respHeader),
    deliver,
  };
  // Outage serving decision (D76/Fix #2): lowered only for an origin-failure case,
  // mirroring the Go reference (omitted otherwise so the golden matches). For a
  // RETURNED-status outage (outageStatus>0) the negative-cache branch needs the origin
  // response header; thread it onto req the same way the harness feeds origin.header.
  if (input.originFailed) {
    req._outageRespHeader = respHeader;
    out.outage = decideOutage(ir, req, !!input.salvageable, input.outageStatus || 0, input.salvageEncoding || "");
  }
  return out;
}
