package engagement

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/b87/scheck/internal/collector/web"
	"github.com/b87/scheck/internal/engagement/gate"
	ereport "github.com/b87/scheck/internal/engagement/report"
	"github.com/b87/scheck/internal/policy"
)

// Every vocabulary value Observe produces survives the copy into the
// report and validates against the report schema's web_observations.
func TestWebObservationsMatchTheReportSchema(t *testing.T) {
	now := time.Date(2026, 12, 11, 9, 0, 0, 0, time.UTC)
	ok := func(raw string, status int) web.Page {
		return web.Page{URL: raw, RequestID: raw, Decision: gate.DecisionSent, Status: status, CollectedAt: now,
			Header: map[string][]string{"Location": {"/login"}}, TLS: &gate.TLSInfo{Verified: true}}
	}
	waf := ok("https://example.com/waf", 403)
	waf.Body = "just a moment"
	pages := []web.Page{ok("https://example.com/", 200), ok("https://example.com/a", 401), ok("https://example.com/b", 302), ok("https://example.com/c", 404), waf,
		{URL: "https://example.com/d", RequestID: "d", Decision: gate.DecisionSent, Status: 200, CollectedAt: now, TLS: &gate.TLSInfo{}},
		{URL: "https://example.com/e", RequestID: "e", Decision: "unavailable:timeout", Sent: true},
		{URL: "https://example.com/f", RequestID: "f", Decision: "refused:excluded"}}
	pages[0].Redactions = []policy.Hit{{Rule: "kv-secret", Bytes: 10, Class: "stripe-key"}}
	obs := webObservations(web.Observe(web.Evidence{Sites: []web.Site{{Name: "example.com", Declared: true, Pages: pages}}}))

	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "engagement-report-schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	var schemaDoc any
	if err := json.Unmarshal(raw, &schemaDoc); err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource("engagement-report-schema.json", schemaDoc); err != nil {
		t.Fatal(err)
	}
	s, err := c.Compile("engagement-report-schema.json#/$defs/web_observations")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(obs)
	var doc any
	_ = json.Unmarshal(b, &doc)
	if err := s.Validate(doc); err != nil {
		t.Fatalf("%v\n%s", err, b)
	}
	seen := map[string]bool{}
	for _, o := range obs.Sites[0].Observations {
		seen[o.Reachability], seen[o.AuthenticationChallenge] = true, true
		if (o.CollectedAt != nil) != (o.Reachability != web.ReachFailed && o.Reachability != web.ReachNotSent) {
			t.Errorf("collected_at %v for %s", o.CollectedAt, o.Reachability)
		}
	}
	for _, v := range []string{"responded", "blocked", "certificate_unverified", "failed", "not_sent", "http_401", "login_redirect", "not_observed", "unknown", "not_applicable"} {
		if !seen[v] {
			t.Errorf("no observation produced %s", v)
		}
	}
	if obs.Sites[0].Observations[0].Redactions[0] != (ereport.RedactionCount{Kind: "stripe-key", Count: 1}) {
		t.Errorf("redactions %+v", obs.Sites[0].Observations[0].Redactions)
	}
}
