package github

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/b87/scheck/internal/finding"
)

// supabaseJWT is a token of a Supabase legacy key's shape; the signature is
// filler.
func supabaseJWT(role string) string {
	enc := base64.RawURLEncoding
	return enc.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + enc.EncodeToString([]byte(`{"iss":"supabase","ref":"abcdefghijklmnopqrst","role":"`+role+`","exp":2000000000}`)) + "." + strings.Repeat("s", 43)
}

// A Lovable project synced to GitHub commits its Supabase anon key: it is
// published to every browser by design and is not filed as a credential in
// history (docs/web-agent-support-plan.md, W2a). A service_role key, or any
// credential beside the anon key, still fires.
func TestHistoryDoesNotFileSupabaseAnonKey(t *testing.T) {
	anon := supabaseJWT("anon")
	for _, tc := range []struct {
		name, body string
		fired      int
		published  int
	}{
		{"anon in client.ts", `export const SUPABASE_PUBLISHABLE_KEY = "` + anon + `";`, 0, 1},
		{"anon under a secret-looking key", `const c = {apikey: "` + anon + `"};`, 0, 1},
		{"service_role fires", `const k = "` + supabaseJWT("service_role") + `";`, 1, 0},
		{"credential appended to an anon key", `const k = "` + anon + "-sk_" + "live_ABCDEFGHIJKLMNOPQRSTUVWX" + `";`, 1, 0},
		{"anon beside a real credential", "const k = \"" + anon + "\";\npassword=opaque-fixture-value\n", 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, sha, _ := historyFixture(t, tc.body)
			e := collectHistoryFixture(t, root, sha, &historySender{})
			if len(e.RepositoriesHistory[0].Locations) == 0 {
				t.Fatal("evidence must keep every location; Judge decides")
			}
			fired := 0
			var disproved *Judgment
			js := JudgeHistory(e)
			for i, j := range js {
				if j.ID != finding.IDGitHubHistoryCredential {
					continue
				}
				switch j.Verdict {
				case Fired:
					fired++
				case Disproved:
					disproved = &js[i]
				}
			}
			if fired != tc.fired {
				t.Fatalf("fired %d, want %d: %+v", fired, tc.fired, js)
			}
			if tc.fired == 0 {
				if disproved == nil || disproved.Details["public_keys"] != tc.published || !strings.Contains(disproved.Excerpt, "Supabase anon key") {
					t.Fatalf("want a disproval naming the anon key: %+v", disproved)
				}
			}
			out, _ := json.Marshal(js)
			if strings.Contains(string(out), "eyJ") || strings.Contains(string(out), "opaque-fixture-value") {
				t.Fatal("judgment carries matched bytes")
			}
		})
	}
}
