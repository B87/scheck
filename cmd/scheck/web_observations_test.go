package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	ereport "github.com/b87/scheck/internal/engagement/report"
)

// A url root's report carries what was observed of each read
// (docs/spec/report.md, "Web observations"). Offline, every read failed:
// none may read as an answer, and authorization is never assessed.
func TestRunReportCarriesWebObservations(t *testing.T) {
	state := hermetic(t)
	path := filepath.Join(t.TempDir(), "engagement.yaml")
	writeFile(t, path, "schema: 1\nengagement: {name: acme, timezone: Europe/Madrid, trigger: routine}\nroots: [{url: https://app.example.com/}]\n")
	if _, msg, code := runEngagement(t, path); code == exitUsage {
		t.Fatalf("exit %d: %s", code, msg)
	}
	raw, err := os.ReadFile(filepath.Join(runDir(t, state, "acme"), "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rep ereport.Report
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatal(err)
	}
	var web *ereport.WebObservations
	for _, a := range rep.Assets {
		if a.ID == "url:https://app.example.com/" {
			web = a.Web
		} else if a.Web != nil {
			t.Errorf("%s carries web observations", a.ID)
		}
	}
	if web == nil || len(web.NotAssessed) != 4 || len(web.Sites) == 0 || len(web.Sites[0].Observations) == 0 {
		t.Fatalf("web observations %+v", web)
	}
	for _, s := range web.Sites {
		for _, o := range s.Observations {
			if o.Reachability == "responded" || o.AuthenticationChallenge != "not_applicable" || o.CollectedAt != nil || o.AuthorizationAssessment != "not_assessed" {
				t.Errorf("an offline read reads as an answer: %+v", o)
			}
		}
	}
}
