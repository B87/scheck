package report

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/b87/scheck/internal/finding"
)

// GCP step 1 is inventory only: a bound root's cloud, data and logging rows
// say what was read and that no GCP control was assessed
// (docs/spec/gcp-collector.md, "Reporting and coverage").

func gcpInput(assets ...AssetInput) Input {
	at := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	return Input{Version: "test", Name: "GCP inventory review", Operator: "Dani", Trigger: "routine", Zone: time.UTC, Path: "engagement.yaml", SHA256: strings.Repeat("a", 64), Started: at, Finished: at.Add(time.Minute), Rerun: "scheck run engagement.yaml", LevelsUsed: []string{"observe"},
		Assets: assets,
		Egress: &EgressInput{Sources: []SourceInput{
			{Source: "gcp", Operator: "Google Cloud", Host: "cloudresourcemanager.googleapis.com", Requests: 5, Sent: []string{assets[0].ID}, Credentials: []string{"GOOGLE_APPLICATION_CREDENTIALS"}},
			{Source: "google", Operator: "Google", Host: "oauth2.googleapis.com", Requests: 1, Sent: []string{assets[0].ID}, Credentials: []string{"GOOGLE_APPLICATION_CREDENTIALS"}}}}}
}

func gcpProjectRoot(*testing.T) Input {
	const asset = "cloud:gcp:example-prod"
	return gcpInput(AssetInput{Name: "prod", ID: asset, Kind: "cloud", Root: true, Status: "collected", Collector: "gcp", Label: "GCP", InventoryRead: true,
		Detail:           "GCP inventory read; no GCP rule is built yet.",
		NetworkPrincipal: &Principal{Identity: "service account scheck@example-sec.iam.gserviceaccount.com", Scopes: []string{"https://www.googleapis.com/auth/cloud-platform"}, ScopesSource: "provider"},
		InventoryNotes: []Note{
			{Kind: "gcp_inventory", Source: asset, Detail: "Read as service account scheck@example-sec.iam.gserviceaccount.com. Google returned the token's scopes as https://www.googleapis.com/auth/cloud-platform; effective permissions were not tested."},
			{Kind: "gcp_inventory", Source: asset, Detail: "Project bound; no GCP security control is assessed in this build."},
		}})
}

func gcpOrganizationRoot(*testing.T) Input {
	const org = "cloud:gcp:organizations/123456789012"
	return gcpInput(
		AssetInput{Name: "org", ID: org, Kind: "cloud", Root: true, Status: "collected", Collector: "gcp", Label: "GCP", InventoryRead: true,
			Detail:           "GCP inventory read; no GCP rule is built yet.",
			NetworkPrincipal: &Principal{Identity: "a user credential (application default credentials)", ScopesSource: "unknown"},
			InventoryNotes: []Note{
				{Kind: "gcp_inventory", Source: org, Detail: "Read as a user credential (application default credentials). Returned credential permissions are unknown; effective permissions were not tested."},
				{Kind: "gcp_inventory", Source: org, Detail: "Organization hierarchy read: projects 3; folders 1; excluded by your exclude entries 1. No GCP security control is assessed in this build."},
			}},
		AssetInput{Name: "prod", ID: "cloud:gcp:example-prod", Kind: "cloud", Status: "collected", Collector: "gcp", Label: "GCP", InventoryRead: true, ReadWith: org, Detail: "read with " + org},
		AssetInput{Name: "gone", ID: "cloud:gcp:example-gone", Kind: "cloud", Status: "not_collected", Reason: "unavailable:not_in_organization", Collector: "gcp", Label: "GCP", ReadWith: org,
			Detail: "the organization's whole hierarchy, read with " + org + ", does not hold this project"},
	)
}

func TestGCPInventoryClaimsNoControl(t *testing.T) {
	for _, mk := range []func(*testing.T) Input{gcpProjectRoot, gcpOrganizationRoot} {
		r := build(mk(t))
		if len(r.Findings) != 0 {
			t.Fatal(r.Findings)
		}
		for _, area := range []finding.Area{finding.AreaCloud, finding.AreaData, finding.AreaLogging} {
			row := row(t, r, string(area))
			if row.Mark != "not_assessed" || len(row.Reasons) == 0 || row.Reasons[0].Reason != "no_rule" || !strings.Contains(row.Reasons[0].Detail, "no GCP security control was assessed") {
				t.Fatalf("%s: %+v", area, row)
			}
			for _, rd := range row.Reasons {
				if rd.Reason == "collector_not_built" {
					t.Fatalf("%s says no collector: %+v", area, row)
				}
			}
		}
		var b bytes.Buffer
		if err := WriteText(&b, r, Options{}); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(b.String(), "collector") && strings.Contains(b.String(), "no collector reads cloud") {
			t.Fatal(b.String())
		}
	}
}

// A GCP root not read whole is said so in its provider's words: never a
// host's lost connection, never "not read by this version", and a partly
// read organization is never "nothing was read".
func TestGCPShortfallWording(t *testing.T) {
	for _, tc := range []struct {
		name, status, reason string
		read                 bool
		want                 string
	}{
		{"cut mid-walk", "incomplete", "insufficient_permission:resourcemanager.projects.list", true, "GCP inventory was not completed (the access scheck was given cannot read this; it needs resourcemanager.projects.list"},
		{"no credential", "not_collected", "no_credentials", false, "GCP inventory was not completed (no access was given for it)"},
		{"another root", "not_collected", "unavailable:tenant_binding", false, "the provider's answer did not name the declared root"},
		{"organization not shown", "not_collected", "insufficient_permission:resourcemanager.organizations.get", false, "it needs resourcemanager.organizations.get"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := gcpOrganizationRoot(t)
			in.Assets = in.Assets[:1]
			a := &in.Assets[0]
			a.Status, a.Reason, a.InventoryRead, a.Detail = tc.status, tc.reason, tc.read, "GCP inventory is incomplete; notes show what was read."
			r := build(in)
			validate(t, schema(t), r)
			var b bytes.Buffer
			if err := WriteText(&b, r, Options{}); err != nil {
				t.Fatal(err)
			}
			text := strings.Join(strings.Fields(b.String()), " ")
			if r.Exit.Code != 2 || !strings.Contains(text, tc.want) {
				t.Fatal(text)
			}
			for _, wrong := range []string{"connection to the host", "this version of scheck does not read it", "not read by this version", "could not be reached"} {
				if strings.Contains(text, wrong) {
					t.Fatalf("%q in %s", wrong, text)
				}
			}
			if tc.read && strings.Contains(text, "Nothing was read") {
				t.Fatal(text)
			}
		})
	}
}
