package policy

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"regexp"
	"slices"
)

// Classification of a redacted value (docs/spec/scope.md, "Responses";
// docs/web-agent-support-plan.md, W2a). A class refines a span's rule and
// never changes its marker, its rule name or what it hides: it is decided
// here, from the bytes the redactor already holds, before any marker
// exists, and only the class name leaves policy.

// ClassSupabaseAnon is a Supabase project's legacy anon key: a JWT whose
// payload names issuer "supabase", role "anon" and a project ref. It is
// published in every browser that loads the app by design; row level
// security, not the key, is what protects the data.
const ClassSupabaseAnon = "supabase-anon"

// PublicByDesign reports whether class names a key its provider publishes
// to browsers by design, so finding it is not finding a credential.
func PublicByDesign(class string) bool {
	return class == ClassSupabaseAnon
}

// containerRules match a value under a key or scheme, so a specific
// detector's match can sit inside one of their spans. Where spans overlap
// the earliest start wins, and a quoted kv-secret value starts at its
// quote, one byte before the token inside it.
var containerRules = []string{"bearer", "json-secret", "kv-secret"}

// supabaseRef is a Supabase project ref.
var supabaseRef = regexp.MustCompile(`^[a-z]{20}$`)

// maxJWTPayload bounds the payload segment decoded.
const maxJWTPayload = 4096

type span struct {
	start, end, order int
	rule              string
}

// kept is a span that won its overlap, with its class.
type kept struct {
	span
	class string
}

// resolve keeps, of overlapping spans, the one that starts first and then
// the earliest-listed rule, and classifies each kept span from its own
// bytes and from the spans it hid. Redact and SecretLocations both use it,
// so a marker and a location always agree.
func resolve(b []byte, spans []span) []kept {
	slices.SortStableFunc(spans, func(x, y span) int {
		if x.start != y.start {
			return x.start - y.start
		}
		return x.order - y.order
	})
	var out []kept
	var inner [][]span
	last := 0
	for _, sp := range spans {
		if sp.start < last {
			// Every span a kept span hid is recorded, so a public class is
			// never given to a span that also covered another detector's
			// match (a token with a credential appended to it).
			if !slices.Contains(containerRules, sp.rule) {
				inner[len(inner)-1] = append(inner[len(inner)-1], sp)
			}
			continue
		}
		out = append(out, kept{span: sp})
		inner = append(inner, nil)
		last = sp.end
	}
	for i := range out {
		if slices.Contains(containerRules, out[i].rule) {
			out[i].class = containerClass(b, out[i].span, inner[i])
		} else if len(inner[i]) == 0 {
			out[i].class = tokenClass(b, out[i].span)
		}
	}
	return out
}

// tokenClass classifies a specific detector's own match.
func tokenClass(b []byte, sp span) string {
	if sp.rule == "jwt" && jwtIsSupabaseAnon(b[sp.start:sp.end]) {
		return ClassSupabaseAnon
	}
	return ""
}

// containerClass names what a generic span holds. Only specific detectors'
// spans that end inside it count. A credential inside it
// is named even when other text surrounds it, so it is never hidden behind
// the generic rule. A public-by-design class is named only when its token
// is the whole value, quotes aside: anything else stays unclassified and is
// treated like today's generic match.
func containerClass(b []byte, w span, inner []span) string {
	var classes []string
	var within []span
	for _, sp := range inner {
		if sp.end <= w.end {
			within = append(within, sp)
		}
	}
	for _, sp := range within {
		classes = append(classes, sp.rule)
		if c := tokenClass(b, sp); c != "" {
			classes[len(classes)-1] = c
		}
	}
	whole := len(within) == 1 && isWholeValue(b, w, within[0])
	return pickClass(classes, whole)
}

// pickClass is the class of a span that hid spans of these classes: the
// first that is not public by design, else the one public class when it
// was the whole value, else none.
func pickClass(classes []string, whole bool) string {
	for _, c := range classes {
		if !PublicByDesign(c) {
			return c
		}
	}
	if whole && len(classes) == 1 && PublicByDesign(classes[0]) {
		return classes[0]
	}
	return ""
}

// isWholeValue reports whether sp covers all of w, or all of w but one pair
// of matching quotes around it.
func isWholeValue(b []byte, w, sp span) bool {
	if sp.start == w.start && sp.end == w.end {
		return true
	}
	if w.end-w.start < 2 || sp.start != w.start+1 || sp.end != w.end-1 {
		return false
	}
	q := b[w.start]
	return (q == '"' || q == '\'') && b[w.end-1] == q
}

// anonClaims are the claims a Supabase legacy anon key carries, and the
// only ones accepted: a sub or any custom claim makes the token a user's.
var anonClaims = []string{"iss", "ref", "role", "iat", "exp"}

// hs256Signature is the base64url length of an HMAC-SHA256 signature.
const hs256Signature = 43

// jwtIsSupabaseAnon decodes a JWT's header and payload and reports whether
// it is exactly a Supabase legacy anon key: header alg HS256, an
// HMAC-SHA256-length signature, and a payload of only iss "supabase", role
// "anon", a project ref and the times, each named once and written without
// escapes. The payload is never kept and the signature never checked: this
// classifies a published value, it does not trust it. Anything else,
// unparsed included, is not this class, so the token is treated as any other
// JWT.
func jwtIsSupabaseAnon(tok []byte) bool {
	parts := bytes.Split(tok, []byte("."))
	if len(parts) != 3 || len(parts[1]) > maxJWTPayload || len(parts[0]) > maxJWTPayload || len(parts[2]) != hs256Signature {
		return false
	}
	var header struct {
		Alg string `json:"alg"`
	}
	if h, err := base64.RawURLEncoding.DecodeString(string(parts[0])); err != nil || json.Unmarshal(h, &header) != nil || header.Alg != "HS256" {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(string(parts[1]))
	// An escape could spell a claim name twice under two spellings, and
	// verifiers differ on which copy wins.
	if err != nil || bytes.ContainsRune(raw, '\\') {
		return false
	}
	var claims map[string]json.RawMessage
	if json.Unmarshal(raw, &claims) != nil {
		return false
	}
	for name := range claims {
		if !slices.Contains(anonClaims, name) || bytes.Count(raw, []byte(`"`+name+`"`)) != 1 {
			return false
		}
	}
	want := map[string]func(string) bool{
		"iss":  func(s string) bool { return s == "supabase" },
		"role": func(s string) bool { return s == "anon" },
		"ref":  supabaseRef.MatchString,
	}
	for name, ok := range want {
		var v string
		if json.Unmarshal(claims[name], &v) != nil || !ok(v) {
			return false
		}
	}
	return true
}
