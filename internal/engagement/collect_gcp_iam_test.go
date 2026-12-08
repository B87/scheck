package engagement

import (
	"encoding/json"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"

	ereport "github.com/b87/scheck/internal/engagement/report"
)

// Check and Analyze of a cloud root's IAM end to end, through the real
// gate in front of a fake Google (docs/spec/gcp-collector.md, "Rules",
// "Verification").

const gcpKeySeed = "seed-gcp-private-key-data-0123456789"

// iamReply answers the IAM reads of one project root: real-shaped bodies,
// with fields the projection must drop.
func iamReply(policy string) func(*http.Request) (int, string) {
	return func(r *http.Request) (int, string) {
		switch r.URL.Path {
		case "/v3/projects/example-prod":
			return 200, `{"name":"projects/111","projectId":"example-prod","state":"ACTIVE"}`
		case "/v3/projects/example-prod:getIamPolicy":
			return 200, policy
		case "/v1/projects/example-prod/serviceAccounts":
			return 200, `{"accounts":[{"email":"deploy@example-prod.iam.gserviceaccount.com","disabled":false,"displayName":"` + gcpDropCanary + `"},` +
				`{"email":"111-compute@developer.gserviceaccount.com","disabled":false}]}`
		case "/v1/projects/example-prod/serviceAccounts/deploy@example-prod.iam.gserviceaccount.com/keys":
			return 200, `{"keys":[{"name":"projects/example-prod/serviceAccounts/deploy@example-prod.iam.gserviceaccount.com/keys/abc123","keyType":"USER_MANAGED",` +
				`"keyOrigin":"GOOGLE_PROVIDED","validAfterTime":"2024-03-02T10:00:00Z","validBeforeTime":"9999-12-31T23:59:59Z","disabled":false,"privateKeyData":"` + gcpKeySeed + `"}]}`
		case "/v1/projects/example-prod/serviceAccounts/111-compute@developer.gserviceaccount.com/keys":
			return 200, `{}`
		case "/compute/v1/projects/example-prod/global/firewalls":
			return 200, firewallsBody
		case "/compute/v1/projects/example-prod/aggregated/instances":
			return 200, instancesBody
		case "/compute/v1/projects/example-prod/aggregated/forwardingRules":
			return 200, `{"items":{"regions/europe-west1":{"warning":{"code":"NO_RESULTS_ON_PAGE","message":"none"}}}}`
		case "/v1/projects/example-prod/instances":
			return 200, sqlBody
		}
		return 404, `{}`
	}
}

// Real-shaped step 3 lists: SSH open to the internet on a running VM that
// runs as the default compute account, and a Cloud SQL instance open to
// everyone with backups off. The free-text fields scheck drops carry the
// canary.
const (
	firewallsBody = `{"kind":"compute#firewallList","items":[{"name":"default-allow-ssh","description":"` + gcpDropCanary + `",` +
		`"network":"https://www.googleapis.com/compute/v1/projects/example-prod/global/networks/default","direction":"INGRESS","priority":65534,"disabled":false,` +
		`"sourceRanges":["0.0.0.0/0"],"allowed":[{"IPProtocol":"tcp","ports":["22"]}],"selfLink":"x","logConfig":{"enable":false}}]}`
	instancesBody = `{"items":{"zones/europe-west1-b":{"instances":[{"name":"web","zone":"https://www.googleapis.com/compute/v1/projects/example-prod/zones/europe-west1-b","status":"RUNNING",` +
		`"metadata":{"items":[{"key":"startup-script","value":"` + gcpDropCanary + `"}]},` +
		`"networkInterfaces":[{"network":"https://www.googleapis.com/compute/v1/projects/example-prod/global/networks/default","networkIP":"10.0.0.2","accessConfigs":[{"type":"ONE_TO_ONE_NAT","natIP":"203.0.113.7"}]}],` +
		`"serviceAccounts":[{"email":"111-compute@developer.gserviceaccount.com","scopes":["https://www.googleapis.com/auth/cloud-platform"]}]}]},` +
		`"zones/us-east1-b":{"warning":{"code":"NO_RESULTS_ON_PAGE","message":"none"}}}}`
	sqlBody = `{"items":[{"name":"main","instanceType":"CLOUD_SQL_INSTANCE","rootPassword":"` + gcpDropCanary + `","settings":{"userLabels":{"x":"` + gcpDropCanary + `"},` +
		`"ipConfiguration":{"ipv4Enabled":true,"authorizedNetworks":[{"value":"0.0.0.0/0","name":"` + gcpDropCanary + `"}],"sslMode":"ALLOW_UNENCRYPTED_AND_ENCRYPTED"},` +
		`"backupConfiguration":{"enabled":false,"pointInTimeRecoveryEnabled":false},"deletionProtectionEnabled":false}}]}`
)

const iamPolicy = `{"version":3,"etag":"BwX","bindings":[` +
	`{"role":"roles/owner","members":["user:Bob.Dev@gmail.com","user:alice@example.com"]},` +
	`{"role":"roles/editor","members":["serviceAccount:111-compute@developer.gserviceaccount.com","serviceAccount:111@cloudservices.gserviceaccount.com","deleted:user:old@example.com?uid=123"]},` +
	`{"role":"roles/editor","members":["serviceAccount:ci@example-prod.iam.gserviceaccount.com"],"condition":{"title":"` + gcpDropCanary + `","expression":"request.time < timestamp(\"2020-01-01T00:00:00Z\")"}},` +
	`{"role":"roles/run.invoker","members":["allUsers"]}]}`

const gcpPeopleFile = gcpProjectFile + `people:
  alice:
    kind: employee
    workspace: [alice@example.com]
`

func findingsOf(out *Outcome) map[string]ereport.Finding {
	got := map[string]ereport.Finding{}
	for _, f := range out.Report.Findings {
		k := f.ID
		if f.Key.Subject != nil {
			k += " " + *f.Key.Subject
		}
		got[k] = f
	}
	return got
}

func TestCheckJudgesAProjectRootsIAM(t *testing.T) {
	f := &fakeGoogle{reply: iamReply(iamPolicy)}
	out, dir := gcpRun(t, gcpPeopleFile, f)
	sent := strings.Join(f.seen(), " ")
	if !strings.Contains(sent, "/keys?keyTypes=USER_MANAGED") || strings.Contains(sent, "ci@example-prod") {
		t.Fatalf("sent %s", sent)
	}
	got := findingsOf(out)
	var ids []string
	for k := range got {
		ids = append(ids, k)
	}
	slices.Sort(ids)
	want := []string{
		"gcp.firewall_admin_port_open gcp:example-prod/firewalls/default-allow-ssh",
		"gcp.project_without_organization gcp:example-prod",
		"gcp.public_binding gcp:example-prod",
		"gcp.sa_editor gcp:example-prod/members/serviceAccount:111-compute@developer.gserviceaccount.com",
		"gcp.sa_key_user_managed gcp:example-prod/serviceAccounts/deploy@example-prod.iam.gserviceaccount.com",
		"gcp.sql_backups_disabled gcp:example-prod/sql/main",
		"gcp.sql_public_authorized_networks gcp:example-prod/sql/main",
		"gcp.sql_ssl_not_required gcp:example-prod/sql/main",
		"identity.unattributed_admin bob.dev@gmail.com",
	}
	if strings.Join(ids, "\n") != strings.Join(want, "\n") {
		t.Fatalf("findings:\n%s", strings.Join(ids, "\n"))
	}
	// A personal Owner raises the project without an organization.
	if f := got["gcp.project_without_organization gcp:example-prod"]; f.Severity != "high" || !strings.Contains(excerpts(f), "user:bob.dev@gmail.com") {
		t.Fatalf("%+v", f)
	}
	if f := got["gcp.sa_key_user_managed gcp:example-prod/serviceAccounts/deploy@example-prod.iam.gserviceaccount.com"]; f.Severity != "medium" || !strings.Contains(excerpts(f), "key abc123, created 2024-03-02") {
		t.Fatalf("%+v", f)
	}
	// The running VM raises the default compute account's Editor, and the
	// database's public address its unencrypted connections.
	if f := got["gcp.sa_editor gcp:example-prod/members/serviceAccount:111-compute@developer.gserviceaccount.com"]; f.Severity != "high" {
		t.Fatalf("%+v", f)
	}
	if f := got["gcp.sql_ssl_not_required gcp:example-prod/sql/main"]; f.Severity != "medium" {
		t.Fatalf("%+v", f)
	}
	if f := got["gcp.firewall_admin_port_open gcp:example-prod/firewalls/default-allow-ssh"]; !strings.Contains(excerpts(f), "tcp:22 (SSH) on web in example-prod") {
		t.Fatalf("%+v", f)
	}
	if out.ExitCode() != 1 {
		t.Fatalf("exit %d", out.ExitCode())
	}
	var notes []string
	for _, n := range out.Report.Notes {
		notes = append(notes, n.Detail)
	}
	all := strings.Join(notes, "\n")
	for _, want := range []string{"still granted to a deleted account (user:old@example.com?uid=123)", "111@cloudservices.gserviceaccount.com",
		"These accounts hold Owner or Editor in gcp:example-prod"} {
		if !strings.Contains(all, want) {
			t.Fatalf("no %q in notes:\n%s", want, all)
		}
	}
	row := gcpRow(t, out, "cloud")
	if row.Mark != "partial" || slices.ContainsFunc(row.NotJudged, func(i ereport.FixedItem) bool { return i.ID == "cloud.keys" }) {
		t.Fatalf("%+v", row)
	}
	if row := gcpRow(t, out, "data"); row.Mark != "partial" || slices.ContainsFunc(row.Reasons, func(r ereport.ReasonDetail) bool {
		return strings.Contains(r.Detail, "no GCP rule for this area is built")
	}) {
		t.Fatalf("%+v", row)
	}
	if row := gcpRow(t, out, "logging"); !strings.Contains(row.Reasons[0].Detail, "no GCP rule for this area is built") {
		t.Fatalf("%+v", row)
	}
	// Plan ordered the one project; Check kept what it read.
	plan, _ := os.ReadFile(dir.File("plan.json"))
	check, _ := os.ReadFile(dir.File("check.json"))
	if !strings.Contains(string(plan), `"project_id": "example-prod"`) || !strings.Contains(string(check), `"abc123"`) {
		t.Fatalf("plan %s\ncheck %s", plan, check)
	}
	// The key's private data and the free text of a condition and an
	// account never pass the projection.
	gcpAbsent(t, out, dir, gcpKeySeed, gcpDropCanary, gcpRefreshSeed, gcpSecretSeed, gcpAccessSeed)
}

// A value in a policy's kept field that redaction removes: the policy is no
// longer whole, so nothing is disproved from it, and the value reaches
// neither the run directory nor the report.
func TestAGCPPolicyRedactionStopsDisproval(t *testing.T) {
	policy := `{"bindings":[{"role":"roles/viewer","members":["user:` + gcpKeptSeed + `@example.com"]}]}`
	f := &fakeGoogle{reply: iamReply(policy)}
	out, dir := gcpRun(t, gcpProjectFile+"redact_extra:\n  - \"SEEDKEPT[0-9]+\"\n", f)
	if out.Report.Redaction.Operator.Matches == 0 {
		t.Fatal("the redaction was not counted")
	}
	seen := 0
	for _, a := range out.Report.Assessments {
		if a.ID == "gcp.public_binding" || a.ID == "gcp.sa_owner" {
			seen++
			if a.Status == "disproved" {
				t.Fatalf("%s disproved over a redacted policy", a.ID)
			}
		}
	}
	if seen != 2 {
		t.Fatalf("%d assessments", seen)
	}
	gcpAbsent(t, out, dir, gcpKeptSeed)
}

const gcpOrgIAMFile = `schema: 1
engagement:
  name: acme
  timezone: Europe/Madrid
  trigger: routine
roots:
  - cloud: gcp:organizations/123456789012
assets:
  prod:
    cloud: gcp:example-prod
data:
  matters_most:
    - {what: orders, asset: "gcp:organizations/123456789012"}
`

// A value in a firewall rule's kept field that redaction removes: the
// rule's sources are no longer read whole, so it is not disproved, and the
// value reaches neither the run directory nor the report while its marker
// does.
func TestAGCPFirewallRedactionStopsDisproval(t *testing.T) {
	base := iamReply(`{}`)
	f := &fakeGoogle{reply: func(r *http.Request) (int, string) {
		switch r.URL.Path {
		case "/compute/v1/projects/example-prod/global/firewalls":
			return 200, `{"items":[{"name":"allow-office","network":"https://www.googleapis.com/compute/v1/projects/example-prod/global/networks/default",` +
				`"direction":"INGRESS","priority":1000,"disabled":false,"sourceRanges":["203.0.113.0/24"],"sourceTags":["` + gcpKeptSeed + `"],"allowed":[{"IPProtocol":"tcp","ports":["22"]}]}]}`
		case "/v1/projects/example-prod/instances":
			return 200, `{"items":[{"name":"main","instanceType":"CLOUD_SQL_INSTANCE","settings":{"ipConfiguration":{"ipv4Enabled":true,"authorizedNetworks":[{"value":"` + gcpKeptSeed + `"}],"sslMode":"ENCRYPTED_ONLY"},"backupConfiguration":{"enabled":true}}}]}`
		}
		return base(r)
	}}
	out, dir := gcpRun(t, gcpProjectFile+"redact_extra:\n  - \"SEEDKEPT[0-9]+\"\n", f)
	if out.Report.Redaction.Operator.Matches < 2 {
		t.Fatalf("%d redactions counted", out.Report.Redaction.Operator.Matches)
	}
	seen := 0
	for _, a := range out.Report.Assessments {
		if a.ID == "gcp.firewall_admin_port_open" || a.ID == "gcp.sql_public_authorized_networks" {
			seen++
			if a.Status == "disproved" {
				t.Fatalf("%s disproved over a redacted list: %+v", a.ID, a)
			}
		}
	}
	if seen < 2 {
		t.Fatalf("%d assessments", seen)
	}
	check, _ := os.ReadFile(dir.File("check.json"))
	if !strings.Contains(string(check), "[REDACTED:") {
		t.Fatal("no redaction marker in check.json")
	}
	gcpAbsent(t, out, dir, gcpKeptSeed)
}

// Through the real gate: a deny restricted to one destination address is
// kept and never counted as blocking, so SSH open on a running VM with an
// external address fires; an allow restricted to destinations abstains
// (docs/spec/gcp-collector.md, "Network").
func TestAGCPDenyToOneDestinationDoesNotBlock(t *testing.T) {
	const net = `"network":"https://www.googleapis.com/compute/v1/projects/example-prod/global/networks/default","direction":"INGRESS","disabled":false,`
	base := iamReply(`{}`)
	f := &fakeGoogle{reply: func(r *http.Request) (int, string) {
		if r.URL.Path == "/compute/v1/projects/example-prod/global/firewalls" {
			return 200, `{"items":[{"name":"allow-ssh",` + net + `"priority":1000,"sourceRanges":["0.0.0.0/0"],"allowed":[{"IPProtocol":"tcp","ports":["22"]}]},` +
				`{"name":"deny-ssh",` + net + `"priority":100,"sourceRanges":["0.0.0.0/0"],"destinationRanges":["10.0.0.99/32"],"denied":[{"IPProtocol":"tcp","ports":["22"]}]},` +
				`{"name":"allow-db",` + net + `"priority":1000,"sourceRanges":["0.0.0.0/0"],"destinationRanges":["10.0.0.2/32"],"allowed":[{"IPProtocol":"tcp","ports":["5432"]}]}]}`
		}
		return base(r)
	}}
	out, _ := gcpRun(t, gcpProjectFile, f)
	got := findingsOf(out)
	j, ok := got["gcp.firewall_admin_port_open gcp:example-prod/firewalls/allow-ssh"]
	if !ok || !strings.Contains(strings.Join(j.NotChecked, " "), "deny-ssh applies only to some destination addresses") {
		t.Fatalf("%+v", got)
	}
	abstained := false
	for _, a := range out.Report.Assessments {
		if a.ID == "gcp.firewall_db_port_open" {
			if a.Status == "disproved" {
				t.Fatalf("an allow to some destinations was disproved: %+v", a)
			}
			abstained = abstained || a.Reason == "unavailable:destination_ranges"
		}
	}
	if !abstained {
		t.Fatalf("no destination-ranges abstention: %+v", out.Report.Assessments)
	}
}

// Under an organization root, a project declared as an asset owns its
// findings and an undeclared one's belong to the root; data.matters_most
// on the organization moves both, and each counts once.
func TestGCPFindingsBelongToTheirProject(t *testing.T) {
	f := &fakeGoogle{reply: func(r *http.Request) (int, string) {
		q := r.URL.Query()
		switch r.URL.Path + " " + q.Get("parent") {
		case "/v3/organizations/123456789012 ":
			return 200, `{"name":"organizations/123456789012","state":"ACTIVE"}`
		case "/v3/projects organizations/123456789012":
			return 200, `{"projects":[{"name":"projects/1","projectId":"example-prod","parent":"organizations/123456789012","state":"ACTIVE"},` +
				`{"name":"projects/3","projectId":"example-dev","parent":"organizations/123456789012","state":"ACTIVE"}]}`
		case "/v3/folders organizations/123456789012", "/v3/organizations/123456789012:getIamPolicy ":
			return 200, `{}`
		case "/v3/projects/example-prod:getIamPolicy ":
			return 200, `{"bindings":[{"role":"roles/editor","members":["serviceAccount:app@example-prod.iam.gserviceaccount.com"]}]}`
		case "/v3/projects/example-dev:getIamPolicy ":
			return 200, `{"bindings":[{"role":"roles/editor","members":["serviceAccount:app@example-dev.iam.gserviceaccount.com"]}]}`
		case "/v1/projects/example-prod/serviceAccounts ", "/v1/projects/example-dev/serviceAccounts ":
			return 200, `{}`
		}
		return 404, `{}`
	}}
	out, _ := gcpRun(t, gcpOrgIAMFile, f)
	owners := map[string]string{}
	for _, f := range out.Report.Findings {
		if f.ID != "gcp.sa_editor" {
			continue
		}
		owners[*f.Key.Subject] = f.Key.Asset
		if f.Severity != "high" {
			t.Fatalf("%s is %s: data.matters_most on the organization did not move it", *f.Key.Subject, f.Severity)
		}
	}
	if len(owners) != 2 || owners["gcp:example-prod/members/serviceAccount:app@example-prod.iam.gserviceaccount.com"] != "cloud:gcp:example-prod" ||
		owners["gcp:example-dev/members/serviceAccount:app@example-dev.iam.gserviceaccount.com"] != "cloud:gcp:organizations/123456789012" {
		t.Fatalf("%v", owners)
	}
	if _, ok := out.Report.Exit.Thresholds["cloud:gcp:example-prod"]; !ok || out.ExitCode() != 1 || out.Open < 2 {
		t.Fatalf("thresholds %v open %d exit %d", out.Report.Exit.Thresholds, out.Open, out.ExitCode())
	}
	// The organization's readout counts the declared project's finding too.
	if mm := out.Report.Summary.MattersMost; len(mm) != 1 || mm[0].Outcome != "raised" || mm[0].Raised != 2 {
		t.Fatalf("%+v", mm)
	}
	raw, _ := json.Marshal(out.Report)
	if strings.Count(string(raw), `"gcp:example-dev/members/serviceAccount:app@example-dev.iam.gserviceaccount.com"`) == 0 {
		t.Fatal("the undeclared project's finding is missing")
	}
}

func excerpts(f ereport.Finding) string {
	var out []string
	for _, e := range f.Evidence {
		out = append(out, e.Excerpt)
	}
	return strings.Join(out, "\n")
}
