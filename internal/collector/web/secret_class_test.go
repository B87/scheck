package web

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/b87/scheck/internal/finding"
	"github.com/b87/scheck/internal/policy"
)

// A live secret key quoted under a secret-looking name is marked kv-secret,
// whose quoted value starts one byte before the token: the rule reads the
// detector policy recorded inside the span (docs/web-agent-support-plan.md,
// W2a), and a public anon key stays silent.
func TestSecretInsideGenericSpanFires(t *testing.T) {
	r, _ := policy.NewRedactor(nil)
	stripe := "sk_" + "live_" + "abcdefghijklmnopqrstuvwx"
	enc := base64.RawURLEncoding
	anon := enc.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + enc.EncodeToString([]byte(`{"iss":"supabase","ref":"abcdefghijklmnopqrst","role":"anon","exp":2000000000}`)) + "." + strings.Repeat("s", 43)
	for _, tc := range []struct {
		name, script, det string
		fires             bool
	}{
		{"stripe under secretKey", `<script>const c={secretKey:"` + stripe + `"}</script>`, "stripe-key", true},
		{"github token under token", `<script>const c={token:'ghp_` + strings.Repeat("a", 36) + `'}</script>`, "github-token", true},
		{"anon key under apikey stays silent", `<script>const c={apikey:"` + anon + `"}</script>`, "stripe-key", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body, hits := r.RedactString("<html><head></head><body>" + tc.script + "</body></html>")
			if strings.Contains(body, "live_") || strings.Contains(body, "ghp_") || strings.Contains(body, "eyJ") || !strings.Contains(body, "[REDACTED:kv-secret:") {
				t.Fatalf("value not redacted or marker missing: %s", body)
			}
			p := goodPage("https://example.com/")
			p.Body, p.Redactions = body, hits
			var got *Judgment
			for _, x := range Judge(siteInput("example.com", p)) {
				if x.ID == finding.IDWebSecretInResponse && strings.HasPrefix(x.Subject.Key, tc.det+":") {
					got = &x
				}
			}
			if got == nil || (got.Verdict == Fired) != tc.fires {
				t.Fatalf("%s: %+v", tc.det, got)
			}
			for _, x := range Judge(siteInput("example.com", p)) {
				if !tc.fires && x.ID == finding.IDWebSecretInResponse && x.Verdict == Fired {
					t.Fatalf("public key fired: %+v", x)
				}
			}
		})
	}
}
