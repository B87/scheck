package engagement

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The Google Cloud declarations of G1 step 5 (docs/spec/engagement.md,
// "Cloud resources"), all checked at intake with no target contact.

const cloudMinimal = `schema: 1
engagement:
  name: acme
  timezone: Europe/Madrid
  trigger: routine
roots:
  - cloud: gcp:organizations/123456789012
  - cloud: gcp:example-prod
exclude:
  - cloud: gcp:example-secret
people:
  dani: {kind: employee, workspace: [dani@example.com]}
  bob: {kind: contractor, google: [bob.dev@gmail.com]}
  sam: {kind: employee}
`

func accepted(id, asset, subject string) string {
	return "intent:\n  accepted_risks:\n" +
		"    - {id: " + id + ", asset: " + asset + ", subject: \"" + subject + "\", reason: known, accepted_by: dani, date: 2026-12-01, expires: 2027-03-01}\n"
}

func TestCloudDeclarationsAccepted(t *testing.T) {
	for _, tc := range []struct{ name, extra string }{
		{"admins by cloud root", "access:\n  admins:\n    gcp:organizations/123456789012: [dani]\n    gcp:example-prod: [dani, bob]\n"},
		{"public bucket", "intent:\n  exposed_on_purpose:\n    - {resource: gcp:example-prod/buckets/example-downloads, audience: internet, reason: downloads}\n"},
		{"public bucket under the organization", "intent:\n  exposed_on_purpose:\n    - {resource: gcp:example-web/buckets/www.example.com, audience: internet, reason: the site}\n"},
		{"quota project on a project root", "assets:\n  prod:\n    cloud: gcp:example-prod\n    quota_project: example-prod\n"},
		{"quota project under the organization", "assets:\n  org:\n    cloud: gcp:organizations/123456789012\n    quota_project: example-billing\n"},
		{"bucket subject", accepted("gcp.bucket_public", "gcp:example-prod", "gcp:example-prod/buckets/example-downloads")},
		{"level subject", accepted("gcp.public_binding", "gcp:organizations/123456789012", "gcp:organizations/123456789012")},
		{"member subject", accepted("gcp.sa_editor", "gcp:example-prod", "gcp:example-prod/members/serviceAccount:111-compute@developer.gserviceaccount.com")},
		{"key subject", accepted("gcp.sa_key_user_managed", "gcp:example-prod", "gcp:example-prod/serviceAccounts/agent@example-prod.iam.gserviceaccount.com")},
		{"firewall subject", accepted("gcp.firewall_admin_port_open", "gcp:example-prod", "gcp:example-prod/firewalls/default-allow-ssh")},
		{"sql subject", accepted("gcp.sql_ssl_not_required", "gcp:example-prod", "gcp:example-prod/sql/main")},
		{"audit subject", accepted("gcp.audit_exempted_member", "gcp:example-prod", "gcp:example-prod/auditConfigs/storage.googleapis.com/serviceAccount:backup@example-prod.iam.gserviceaccount.com")},
		{"log route subject", accepted("gcp.audit_logs_excluded", "gcp:example-prod", "gcp:example-prod/sinks/_default/exclusions/drop-gcs-reads")},
		{"project exclusion subject", accepted("gcp.audit_logs_excluded", "gcp:example-prod", "gcp:example-prod/exclusions/drop-all")},
		{"a project's resource on the organization", accepted("gcp.bucket_public", "gcp:organizations/123456789012", "gcp:example-web/buckets/www.example.com")},
		{"a folder on the organization", accepted("gcp.public_binding", "gcp:organizations/123456789012", "gcp:folders/77")},
		{"a discovered project by its canonical id", accepted("gcp.bucket_public", "cloud:gcp:example-web", "gcp:example-web/buckets/www.example.com")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Parse("e.yaml", []byte(cloudMinimal+tc.extra), testOpts); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestCloudDeclarationsRefused(t *testing.T) {
	for _, tc := range []struct{ name, file, key, msg string }{
		{"admin without an address", cloudMinimal + "access:\n  admins:\n    gcp:example-prod: [sam]\n", "access.admins.gcp:example-prod[0]", "has no Workspace or google address"},
		{"admins of a project under a root", cloudMinimal + "assets:\n  web:\n    cloud: gcp:example-web\naccess:\n  admins:\n    web: [dani]\n", "access.admins.web", "not a cloud root"},
		{"google twice across lists", cloudMinimal + "  dup: {kind: employee, google: [Dani@example.com]}\n", "people.dup.google[0]", "is also people.dani.workspace[0]"},
		{"google not an address", cloudMinimal + "  bad: {kind: employee, google: [bob]}\n", "people.bad.google[0]", "is not an address"},
		{"url and resource", cloudMinimal + "intent:\n  exposed_on_purpose:\n    - {url: https://example.com/, resource: gcp:example-prod/buckets/b1x, audience: internet, reason: r}\n", "intent.exposed_on_purpose[0]", "has both url and resource"},
		{"neither", cloudMinimal + "intent:\n  exposed_on_purpose:\n    - {audience: internet, reason: r}\n", "intent.exposed_on_purpose[0].url", ""},
		{"a public database", cloudMinimal + "intent:\n  exposed_on_purpose:\n    - {resource: gcp:example-prod/sql/main, audience: internet, reason: r}\n", "intent.exposed_on_purpose[0].resource", "only a bucket can be declared public on purpose in this build; no finding about a Cloud SQL instance is lowered by it."},
		{"a wildcard", cloudMinimal + "intent:\n  exposed_on_purpose:\n    - {resource: gcp:example-prod/buckets/*, audience: internet, reason: r}\n", "intent.exposed_on_purpose[0].resource", "wildcards are not accepted"},
		{"an excluded project", cloudMinimal + "intent:\n  exposed_on_purpose:\n    - {resource: gcp:example-secret/buckets/b1x, audience: internet, reason: r}\n", "intent.exposed_on_purpose[0].resource", "excluded by cloud:gcp:example-secret"},
		{"a resource declared not exposed", cloudMinimal + "intent:\n  not_exposed:\n    - {resource: gcp:example-prod/buckets/b1x, audience: vpn}\n", "intent.not_exposed[0].resource", "only intent.exposed_on_purpose takes a cloud resource"},
		{"quota project outside the root", cloudMinimal + "assets:\n  prod:\n    cloud: gcp:example-prod\n    quota_project: example-other\n", "assets.prod.quota_project", "not under cloud:gcp:example-prod"},
		{"quota project excluded", cloudMinimal + "assets:\n  org:\n    cloud: gcp:organizations/123456789012\n    quota_project: example-secret\n", "assets.org.quota_project", "excluded by cloud:gcp:example-secret"},
		{"quota project on a non-root", cloudMinimal + "assets:\n  web:\n    cloud: gcp:example-web\n    quota_project: example-web\n", "assets.web.quota_project", "not a root"},
		{"quota project on a domain", strings.Replace(cloudMinimal, "roots:\n", "roots:\n  - domain: example.com\n", 1) + "assets:\n  site:\n    domain: example.com\n    quota_project: example-prod\n", "assets.site.quota_project", "applies only to a cloud asset"},
		{"a malformed subject", cloudMinimal + accepted("gcp.bucket_public", "gcp:example-prod", "example-downloads"), "intent.accepted_risks[0].subject", "write gcp:<project-id>/<kind>/<name>"},
		{"a member of another type", cloudMinimal + accepted("gcp.sa_owner", "gcp:example-prod", "gcp:example-prod/members/user:dani@example.com"), "intent.accepted_risks[0].subject", "not a member scheck can name"},
		{"an excluded subject", cloudMinimal + accepted("gcp.sql_ssl_not_required", "gcp:example-prod", "gcp:example-secret/sql/main"), "intent.accepted_risks[0].subject", "excluded by"},
		{"an uppercase member", cloudMinimal + accepted("gcp.sa_owner", "gcp:example-prod", "gcp:example-prod/members/serviceAccount:Deploy@example-prod.iam.gserviceaccount.com"), "intent.accepted_risks[0].subject", "lowercase"},
		{"a bad log route", cloudMinimal + accepted("gcp.audit_logs_excluded", "gcp:example-prod", "gcp:example-prod/sinks/other"), "intent.accepted_risks[0].subject", "sinks/_default"},
		{"a subject in another project", cloudMinimal + accepted("gcp.bucket_public", "gcp:example-prod", "gcp:example-web/buckets/www.example.com"), "intent.accepted_risks[0].subject", "is in example-web, not in cloud:gcp:example-prod, the entry's asset"},
		{"a level above a project asset", cloudMinimal + accepted("gcp.public_binding", "gcp:example-prod", "gcp:organizations/123456789012"), "intent.accepted_risks[0].subject", "names a folder or organization, which is not in cloud:gcp:example-prod"},
		{"another organization", cloudMinimal + accepted("gcp.sa_editor", "gcp:organizations/123456789012", "gcp:organizations/999/members/serviceAccount:a@b.iam.gserviceaccount.com"), "intent.accepted_risks[0].subject", "names organizations/999, not cloud:gcp:organizations/123456789012"},
		{"a cloud subject on a domain", strings.Replace(cloudMinimal, "roots:\n", "roots:\n  - domain: example.com\n", 1) + accepted("gcp.bucket_public", "example.com", "gcp:example-prod/buckets/example-downloads"), "intent.accepted_risks[0].subject", "is not a cloud root or project"},
		{"an organization without an organization root", strings.Replace(cloudMinimal, "  - cloud: gcp:organizations/123456789012\n", "", 1) +
			accepted("gcp.public_binding", "gcp:example-prod", "gcp:organizations/123456789012"), "intent.accepted_risks[0].subject", "no organization is a root"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse("e.yaml", []byte(tc.file), testOpts)
			var errs Errors
			if !errors.As(err, &errs) {
				t.Fatalf("want Errors, got %v", err)
			}
			for _, e := range errs {
				if e.Key == tc.key && strings.Contains(e.Msg, tc.msg) {
					return
				}
			}
			t.Fatalf("want %s: ...%s...; got\n%v", tc.key, tc.msg, err)
		})
	}
}

// Every subject a GCP finding carries in the report goldens, and the audit
// exemption forms Google may return verbatim, parse as an accepted risk's
// subject: what the report's paste block prints, intake takes.
func TestEveryReportedCloudSubjectParses(t *testing.T) {
	var subjects [][3]string
	for _, name := range []string{"gcp-project-root.json", "gcp-organization-root.json"} {
		raw, err := os.ReadFile(filepath.Join("report", "testdata", "golden", name))
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Findings []struct {
				Key struct{ ID, Asset, Subject string } `json:"key"`
			} `json:"findings"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		for _, f := range doc.Findings {
			subjects = append(subjects, [3]string{f.Key.ID, f.Key.Subject, f.Key.Asset})
		}
	}
	for _, extra := range []string{"allUsers", "deleted:user:old@example.com?uid=123", "domain:example.com", "group:ops@example.com"} {
		subjects = append(subjects, [3]string{"gcp.audit_exempted_member", "gcp:example-prod/auditConfigs/allServices/" + extra, "cloud:gcp:example-prod"})
	}
	cloud := 0
	for _, s := range subjects {
		kind := testOpts.FindingSubject(s[0])
		if !slices.Contains(cloudSubjectKinds, kind) {
			continue
		}
		cloud++
		project, above, err := parseCloudSubject(kind, s[1])
		if err != nil {
			t.Errorf("%s %s: %v", s[0], s[1], err)
			continue
		}
		// The asset the report pairs it with is one the subject lies in.
		asset, ok := ParseID(s[2])
		if !ok {
			t.Fatalf("%s: asset %q", s[0], s[2])
		}
		if err := cloudSubjectUnder(asset, s[1], project, above); err != nil {
			t.Errorf("%s %s on %s: %v", s[0], s[1], s[2], err)
		}
	}
	if cloud < 10 {
		t.Fatalf("only %d cloud subjects", cloud)
	}
}
