package policy

import (
	"encoding/base64"
	"strings"
	"testing"
)

// fakeJWT builds a token of the shape the jwt rule matches; the signature is
// filler, never checked.
func fakeJWT(payload string) string {
	enc := base64.RawURLEncoding
	return enc.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + enc.EncodeToString([]byte(payload)) + "." + strings.Repeat("s", 43)
}

var (
	anonJWT    = fakeJWT(`{"iss":"supabase","ref":"abcdefghijklmnopqrst","role":"anon","iat":1700000000,"exp":2000000000}`)
	serviceJWT = fakeJWT(`{"iss":"supabase","ref":"abcdefghijklmnopqrst","role":"service_role","iat":1700000000,"exp":2000000000}`)
	stripeLive = "sk_" + "live_" + "abcdefghijklmnopqrstuvwx"
)

func TestClassifyRecordsClassWithoutChangingMarkers(t *testing.T) {
	r, _ := NewRedactor(nil)
	for _, tc := range []struct {
		name, text, rule, class string
	}{
		{"anon key on its own", `const SUPABASE_PUBLISHABLE_KEY = "` + anonJWT + `";`, "jwt", ClassSupabaseAnon},
		{"service_role key stays a jwt", `const k = "` + serviceJWT + `";`, "jwt", ""},
		{"anon key as a quoted kv-secret value", `apikey: "` + anonJWT + `"`, "kv-secret", ClassSupabaseAnon},
		{"anon key as a JSON member: the token starts where the value does", `{"api_key": "` + anonJWT + `"}`, "jwt", ClassSupabaseAnon},
		{"anon key after Bearer", `Authorization: Bearer ` + anonJWT, "bearer", ClassSupabaseAnon},
		{"anon key with other text is not exempt", `token="v1 ` + anonJWT + `"`, "kv-secret", ""},
		{"stripe key hidden by kv-secret is named", `secretKey:"` + stripeLive + `"`, "kv-secret", "stripe-key"},
		{"stripe key beside an anon key wins", `token="` + anonJWT + ` ` + stripeLive + `"`, "kv-secret", "stripe-key"},
		{"google key hidden by kv-secret is named", `apiKey: "AIza` + strings.Repeat("A", 35) + `"`, "kv-secret", "google-api-key"},
		{"credential appended to an anon key", `const k = "` + anonJWT + "-sk_" + "live_ABCDEFGHIJKLMNOPQRSTUVWX" + `";`, "jwt", ""},
		{"plain generic value", `password="opaque-value"`, "kv-secret", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			red, hits := r.RedactString(tc.text)
			if len(hits) != 1 || hits[0].Rule != tc.rule || hits[0].Class != tc.class {
				t.Fatalf("hits %+v, want rule %s class %q", hits, tc.rule, tc.class)
			}
			if !strings.Contains(red, Marker(tc.rule, hits[0].Bytes)) || strings.Contains(red, "eyJ") || strings.Contains(red, "live_") {
				t.Fatalf("marker or value: %s", red)
			}
			locs, _ := SecretLocations([]byte(tc.text), "")
			if len(locs) != 1 || locs[0].Rule != tc.rule || locs[0].Class != tc.class || locs[0].Marker != Marker(tc.rule, hits[0].Bytes) {
				t.Fatalf("locations %+v disagree with hits %+v", locs, hits)
			}
		})
	}
}

func TestSupabaseAnonIsExactOnly(t *testing.T) {
	for _, payload := range []string{
		`{"iss":"supabase","ref":"abcdefghijklmnopqrst","role":"service_role"}`,
		`{"iss":"supabase","ref":"abcdefghijklmnopqrst","role":"anon","role":"service_role"}`,
		`{"iss":"supabase","ref":"abcdefghijklmnopqrst","role":"service_role","role":"anon"}`,
		`{"iss":"supabase","ref":"abcdefghijklmnopqrst","ROLE":"anon"}`,
		`{"iss":"supabase","ref":"short","role":"anon"}`,
		`{"iss":"https://abcdefghijklmnopqrst.supabase.co/auth/v1","ref":"abcdefghijklmnopqrst","role":"anon"}`,
		`{"iss":"supabase","ref":"abcdefghijklmnopqrst","role":["anon"]}`,
		`not json at all`,
		`{"iss":"supabase","ref":"abcdefghijklmnopqrst","\u0072ole":"service_role","role":"anon"}`,
		`{"iss":"supabase","ref":"abcdefghijklmnopqrst","role":"anon","sub":"6f1c","is_admin":true}`,
	} {
		if jwtIsSupabaseAnon([]byte(fakeJWT(payload))) {
			t.Errorf("classified as anon: %s", payload)
		}
	}
	if jwtIsSupabaseAnon([]byte("eyJabc.!!!!.sig")) || jwtIsSupabaseAnon([]byte(fakeJWT(`{"x":"`+strings.Repeat("a", maxJWTPayload)+`"}`))) {
		t.Error("unparsed or oversized payload classified")
	}
	parts := strings.Split(anonJWT, ".")
	none := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
	for _, tok := range []string{
		parts[0] + "." + parts[1] + "." + parts[2] + "-sk_" + "live_ABCDEFGHIJKLMNOPQRSTUVWX",
		parts[0] + "." + parts[1] + "." + parts[2][:20],
		none + "." + parts[1] + "." + parts[2],
	} {
		if jwtIsSupabaseAnon([]byte(tok)) {
			t.Errorf("classified as anon: %s", tok)
		}
	}
	if !jwtIsSupabaseAnon([]byte(anonJWT)) {
		t.Error("anon key not classified")
	}
}

func TestRedactJSONKeepsTheHiddenDetector(t *testing.T) {
	r, _ := NewRedactor(nil)
	for _, tc := range []struct{ body, rule, class string }{
		{`{"token": "v1 ` + stripeLive + `"}`, "json-secret", "stripe-key"},
		{`{"token": "v1 ` + anonJWT + `"}`, "json-secret", ""},
		{`{"token": "` + anonJWT + `"}`, "jwt", ClassSupabaseAnon},
	} {
		red, hits, err := r.RedactJSON([]byte(tc.body))
		if err != nil || len(hits) != 1 || hits[0].Rule != tc.rule || hits[0].Class != tc.class {
			t.Fatalf("%s: %+v %v", tc.body, hits, err)
		}
		if strings.Contains(string(red), "live_") || strings.Contains(string(red), "eyJ") {
			t.Fatalf("value kept: %s", red)
		}
	}
}

func TestHitKind(t *testing.T) {
	if (Hit{Rule: "kv-secret", Bytes: 3, Class: "stripe-key"}).Kind() != "stripe-key" || (Hit{Rule: "jwt"}).Kind() != "jwt" {
		t.Fatal("kind")
	}
	if !PublicByDesign(ClassSupabaseAnon) || PublicByDesign("jwt") || PublicByDesign("") || PublicByDesign("google-api-key") {
		t.Fatal("public by design")
	}
}
