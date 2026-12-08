package report

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/b87/scheck/internal/collector/gcp"
	"github.com/b87/scheck/internal/finding"
)

// A GCP root as the engagement hands it over after Check and Analyze: the
// collector's judgments, coverage plans and notes, graded
// (docs/spec/gcp-collector.md, "Reporting and coverage").

func gcpInput(assets ...AssetInput) Input {
	at := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	return Input{Version: "test", Name: "GCP review", Operator: "Dani", Trigger: "routine", Zone: time.UTC, Path: "engagement.yaml", SHA256: strings.Repeat("a", 64), Started: at, Finished: at.Add(time.Minute), Rerun: "scheck run engagement.yaml", LevelsUsed: []string{"observe"},
		Assets: assets,
		Egress: &EgressInput{Sources: []SourceInput{
			{Source: "gcp", Operator: "Google Cloud", Host: "cloudresourcemanager.googleapis.com", Requests: 5, Sent: []string{assets[0].ID}, Credentials: []string{"GOOGLE_APPLICATION_CREDENTIALS"}},
			{Source: "gcp", Operator: "Google Cloud", Host: "iam.googleapis.com", Requests: 3, Sent: []string{assets[0].ID}, Credentials: []string{"GOOGLE_APPLICATION_CREDENTIALS"}},
			{Source: "gcp", Operator: "Google Cloud", Host: "compute.googleapis.com", Requests: 3, Sent: []string{assets[0].ID}, Credentials: []string{"GOOGLE_APPLICATION_CREDENTIALS"}},
			{Source: "gcp", Operator: "Google Cloud", Host: "sqladmin.googleapis.com", Requests: 1, Sent: []string{assets[0].ID}, Credentials: []string{"GOOGLE_APPLICATION_CREDENTIALS"}},
			{Source: "gcp", Operator: "Google Cloud", Host: "storage.googleapis.com", Requests: 3, Sent: []string{assets[0].ID}, Credentials: []string{"GOOGLE_APPLICATION_CREDENTIALS"}},
			{Source: "gcp", Operator: "Google Cloud", Host: "logging.googleapis.com", Requests: 2, Sent: []string{assets[0].ID}, Credentials: []string{"GOOGLE_APPLICATION_CREDENTIALS"}},
			{Source: "google", Operator: "Google", Host: "oauth2.googleapis.com", Requests: 1, Sent: []string{assets[0].ID}, Credentials: []string{"GOOGLE_APPLICATION_CREDENTIALS"}}}}}
}

var gcpReadAt = time.Date(2026, 12, 8, 12, 0, 30, 0, time.UTC)

func gcpRead(id string) gcp.Read {
	return gcp.Read{RequestID: id, Decision: "sent", Status: 200, CollectedAt: gcpReadAt, Sent: true}
}

func gcpPolicy(level, id string, bindings ...gcp.IAMBinding) gcp.PolicyRead {
	return gcp.PolicyRead{Level: level, Read: gcpRead(id), Bindings: bindings, Whole: true}
}

// gcpLists are a project's step 3 lists, each read whole by one request.
func gcpLists(p *gcp.ProjectRead, id string, fws []gcp.Firewall, vms []gcp.Instance, sql []gcp.SQLInstance) {
	p.Firewalls = gcp.ListRead[gcp.Firewall]{Items: fws, Complete: true, Reads: []gcp.Read{gcpRead(id + "f")}}
	p.Instances = gcp.ListRead[gcp.Instance]{Items: vms, Complete: true, Reads: []gcp.Read{gcpRead(id + "i")}}
	p.ForwardingRules = gcp.ListRead[gcp.ForwardingRule]{Items: []gcp.ForwardingRule{}, Complete: true, Reads: []gcp.Read{gcpRead(id + "r")}}
	p.SQL = gcp.ListRead[gcp.SQLInstance]{Items: sql, Complete: true, Reads: []gcp.Read{gcpRead(id + "s")}}
	// Step 4's lists, empty and whole unless a root sets them.
	p.Buckets = gcp.ListRead[gcp.Bucket]{Items: []gcp.Bucket{}, Complete: true, Reads: []gcp.Read{gcpRead(id + "b")}}
	p.Sinks = gcp.ListRead[gcp.Sink]{Items: []gcp.Sink{}, Complete: true, Reads: []gcp.Read{gcpRead(id + "k")}}
	p.Exclusions = gcp.ListRead[gcp.Exclusion]{Items: []gcp.Exclusion{}, Complete: true, Reads: []gcp.Read{gcpRead(id + "x")}}
}

// gcpDefaultFilter is the _Default sink's filter as Google creates it.
const gcpDefaultFilter = `NOT LOG_ID("cloudaudit.googleapis.com/activity") AND NOT LOG_ID("externalaudit.googleapis.com/activity") AND ` +
	`NOT LOG_ID("cloudaudit.googleapis.com/system_event") AND NOT LOG_ID("externalaudit.googleapis.com/system_event") AND ` +
	`NOT LOG_ID("cloudaudit.googleapis.com/access_transparency") AND NOT LOG_ID("externalaudit.googleapis.com/access_transparency")`

func gcpWith(a *AssetInput, e gcp.Evidence, c gcp.Context) {
	a.Judged = gcp.Judge(e, a.ID, c)
	a.Coverage = e.Coverage()
	a.PopulationIncomplete = e.PopulationIncomplete()
	for _, n := range gcp.Notes(e, a.ID, c) {
		a.InventoryNotes = append(a.InventoryNotes, Note{Kind: n.Kind, Source: n.Source, Detail: n.Detail})
	}
}

// A project root outside any organization: a personal Owner, the default
// compute account with Editor, a public invoker grant, and a deploy key.
//
//go:fix inline
func gcpProjectRoot(*testing.T) Input {
	const asset = "cloud:gcp:example-prod"
	a := AssetInput{Name: "prod", ID: asset, Kind: "cloud", Root: true, Status: "collected", Collector: "gcp", Label: "GCP", InventoryRead: true,
		Detail:           "GCP inventory, IAM policies, service accounts and keys, buckets, firewall rules, instances, Cloud SQL instances and log settings read; notes and coverage show any unresolved evidence.",
		NetworkPrincipal: &Principal{Identity: "service account scheck@example-sec.iam.gserviceaccount.com", Scopes: []string{"https://www.googleapis.com/auth/cloud-platform"}, ScopesSource: "provider"},
		InventoryNotes: []Note{
			{Kind: "gcp_inventory", Source: asset, Detail: "Read as service account scheck@example-sec.iam.gserviceaccount.com. Google returned the token's scopes as https://www.googleapis.com/auth/cloud-platform. A token with the cloud-platform scope can do more than scheck sends; the credential note says which of the write permissions scheck tested it holds."},
			{Kind: "gcp_inventory", Source: asset, Detail: "Project bound; Check reads its IAM policy, service accounts and keys, firewall rules, instances, forwarding rules, Cloud SQL instances, storage buckets and their policies, and log sinks and exclusions."},
		}}
	// The credential check found write and data-read permissions: the
	// unranked warning, as the collector words it.
	cred := gcp.Evidence{Credential: &gcp.CredentialCheck{Version: "gcp-credential-permissions:2026-12-08", Projects: []gcp.CredentialRead{
		{Project: "example-prod", Outcome: gcp.CredentialBeyondReads, Held: []string{"resourcemanager.projects.setIamPolicy", "storage.objects.get"}}}}}
	n := gcp.CredentialNote(cred, asset)
	a.InventoryNotes = append(a.InventoryNotes, Note{Kind: n.Kind, Source: n.Source, Detail: n.Detail})
	const deploy, compute = "deploy@example-prod.iam.gserviceaccount.com", "111-compute@developer.gserviceaccount.com"
	e := gcp.Evidence{Binding: gcp.Binding{Project: "example-prod", Number: "111", Parent: "none", State: "ACTIVE", Read: gcpRead("g000001")},
		Projects: gcp.Population[gcp.Project]{Complete: true}, Folders: gcp.Population[gcp.Folder]{Complete: true},
		Check: &gcp.Checked{Projects: []gcp.ProjectRead{{ID: "example-prod", Number: "111", Parent: "none",
			Policy: gcpPolicy("gcp:example-prod", "g000002",
				gcp.IAMBinding{Role: "roles/owner", Members: []string{"user:bob.dev@gmail.com", "user:alice@example.com"}},
				gcp.IAMBinding{Role: "roles/editor", Members: []string{"serviceAccount:" + compute, "serviceAccount:111@cloudservices.gserviceaccount.com", "deleted:user:old@example.com?uid=123"}},
				gcp.IAMBinding{Role: "roles/run.invoker", Members: []string{"allUsers"}}),
			Accounts: gcp.AccountsRead{Complete: true, Reads: []gcp.Read{gcpRead("g000003")}, Items: []gcp.ServiceAccount{{Email: deploy, Disabled: new(false)}, {Email: compute, Disabled: new(false)}}},
			Keys: []gcp.KeyList{
				{Email: deploy, Read: gcpRead("g000004"), Whole: true, Keys: []gcp.Key{{ID: "abc123", Type: "USER_MANAGED", Origin: "GOOGLE_PROVIDED", ValidAfter: "2024-03-02T10:00:00Z", ValidBefore: "9999-12-31T23:59:59Z", Disabled: new(false)}}},
				{Email: compute, Read: gcpRead("g000005"), Whole: true},
			}}},
			Selection: finding.Selection{Kind: "projects", Unit: "projects", Read: 1, InScope: 1, Budget: gcp.RequestBudget, Spent: 8}},
	}
	// SSH open to the internet on a running VM that runs as the default
	// compute account with the cloud-platform scope, a database rule with
	// no instance behind it, and a Cloud SQL instance open to everyone with
	// backups off.
	const network = "projects/example-prod/global/networks/default"
	prio, off, on := 1000, false, true
	gcpLists(&e.Check.Projects[0], "g00000",
		[]gcp.Firewall{
			{Name: "default-allow-ssh", Network: network, Direction: "INGRESS", Priority: &prio, Disabled: &off, SourcesGiven: true, SourceRanges: []string{"0.0.0.0/0"}, Allowed: []gcp.PortRule{{Protocol: "tcp", Ports: []string{"22"}}}},
			{Name: "allow-postgres", Network: network, Direction: "INGRESS", Priority: &prio, Disabled: &off, SourcesGiven: true, SourceRanges: []string{"0.0.0.0/0"}, TargetTags: []string{"db"}, Allowed: []gcp.PortRule{{Protocol: "tcp", Ports: []string{"5432"}}}},
		},
		[]gcp.Instance{{Project: "example-prod", Name: "web", Zone: "europe-west1-b", Status: "RUNNING", Interfaces: []gcp.Interface{{Network: network, External4: &on, External6: &off}},
			Accounts: []gcp.VMAccount{{Email: compute, Scopes: []string{"https://www.googleapis.com/auth/cloud-platform"}}}}},
		[]gcp.SQLInstance{{Name: "main", Type: "CLOUD_SQL_INSTANCE", HasIPConfig: true, IPv4: &on, HasNetworks: true, Networks: []string{"0.0.0.0/0"}, SSLMode: "ENCRYPTED_ONLY",
			HasBackup: true, Backups: &off, PITR: &off, DeletionProtection: &off}})
	// A bucket readable by anyone, a declared backup bucket that keeps
	// versions, and an exclusion on the _Default sink that drops Data
	// Access audit logs.
	p := &e.Check.Projects[0]
	p.Buckets.Items = []gcp.Bucket{
		{Name: "example-exports", Uniform: &on, PAP: "inherited", Versioning: &off, ACLKnown: true},
		{Name: "example-backups", Uniform: &on, PAP: "enforced", Versioning: &on, ACLKnown: true},
	}
	p.BucketPolicies = []gcp.BucketPolicy{
		{Bucket: "example-exports", Policy: gcpPolicy("gcp:example-prod/buckets/example-exports", "g000020", gcp.IAMBinding{Role: "roles/storage.objectViewer", Members: []string{"allUsers"}})},
		{Bucket: "example-backups", Policy: gcpPolicy("gcp:example-prod/buckets/example-backups", "g000021")},
	}
	p.Sinks.Items = []gcp.Sink{
		{Name: "_Required", Disabled: &off, HasFilter: true, Filter: `LOG_ID("cloudaudit.googleapis.com/activity") OR LOG_ID("externalaudit.googleapis.com/activity")`},
		{Name: "_Default", Disabled: &off, HasFilter: true, Filter: gcpDefaultFilter,
			Exclusions: []gcp.Exclusion{{Name: "drop-reads", Filter: `LOG_ID("cloudaudit.googleapis.com/data_access")`, Disabled: &off}}},
	}
	// access.admins lists alice for the root; bob signs in with a personal
	// Google account declared under people[].google.
	gcpWith(&a, e, gcp.Context{BackupResources: []gcp.BackupResource{{Project: "example-prod", Kind: "buckets", Name: "example-backups"}},
		People:         []gcp.Person{{Handle: "alice", Addresses: []string{"alice@example.com"}, Kind: "employee"}, {Handle: "bob", Addresses: []string{"bob.dev@gmail.com"}, Kind: "contractor"}},
		ExpectedAdmins: []string{"alice"}, AdminsDeclared: true})
	in := gcpInput(a)
	// C4: the declared backup bucket is in the project of a Cloud SQL
	// instance (BackupPlaces), as the engagement words it.
	in.ContextNotes = []ContextNote{{Kind: NoteContextBackups, Source: "data.backups[0]",
		Detail: "`data.backups[0]` names bucket example-backups in example-prod, which also holds a Cloud SQL instance. Your backups are in the same project as the database they back up; one compromised Owner can delete both."}}
	return graded(in)
}

// An organization root: a public grant on the organization, a folder
// policy refused, a declared project owning its own finding, and a
// declared project the hierarchy does not hold.
func gcpOrganizationRoot(*testing.T) Input {
	const org = "cloud:gcp:organizations/123456789012"
	a := AssetInput{Name: "org", ID: org, Kind: "cloud", Root: true, Status: "collected", Collector: "gcp", Label: "GCP", InventoryRead: true,
		Detail:           "GCP inventory, IAM policies, service accounts and keys, buckets, firewall rules, instances, Cloud SQL instances and log settings read; notes and coverage show any unresolved evidence.",
		NetworkPrincipal: &Principal{Identity: "a user credential (application default credentials)", ScopesSource: "unknown"},
		InventoryNotes: []Note{
			{Kind: "gcp_inventory", Source: org, Detail: "Read as a user credential (application default credentials). Google did not return the token's scopes. A token with the cloud-platform scope can do more than scheck sends; the credential note says which of the write permissions scheck tested it holds."},
			{Kind: "gcp_inventory", Source: org, Detail: "Organization hierarchy read: projects 3; folders 1; excluded by your exclude entries 1. Check reads the IAM policies of the organization, its folders and each project, and each project's service accounts and keys, firewall rules, instances, forwarding rules, Cloud SQL instances, storage buckets and their policies, and log sinks and exclusions."},
		}}
	e := gcpOrgEvidence()
	// The credential check: two projects answered with none of the list,
	// one refused, so whether the credential can change anything was not
	// determined.
	e.Credential = &gcp.CredentialCheck{Version: "gcp-credential-permissions:2026-12-08", Projects: []gcp.CredentialRead{
		{Project: "example-prod", Outcome: gcp.CredentialNoneObserved}, {Project: "example-dev", Outcome: gcp.CredentialNoneObserved},
		{Project: "example-team", Outcome: gcp.CredentialUnknown, Read: gcp.Read{Reason: "insufficient_permission:resourcemanager.projects.get"}}}}
	n := gcp.CredentialNote(e, org)
	a.InventoryNotes = append(a.InventoryNotes, Note{Kind: n.Kind, Source: n.Source, Detail: n.Detail})
	gcpWith(&a, e, gcp.Context{Declared: map[string]string{"example-prod": "cloud:gcp:example-prod"}})
	return graded(gcpInput(a,
		AssetInput{Name: "prod", ID: "cloud:gcp:example-prod", Kind: "cloud", Status: "collected", Collector: "gcp", Label: "GCP", InventoryRead: true, ReadWith: org, Detail: "read with " + org},
		AssetInput{Name: "gone", ID: "cloud:gcp:example-gone", Kind: "cloud", Status: "not_collected", Reason: "unavailable:not_in_organization", Collector: "gcp", Label: "GCP", ReadWith: org,
			Detail: "the organization's whole hierarchy, read with " + org + ", does not hold this project"},
	))
}

// gcpOrgEvidence is the organization root's evidence after Check.
func gcpOrgEvidence() gcp.Evidence {
	project := func(id, n string, policy gcp.PolicyRead) gcp.ProjectRead {
		p := gcp.ProjectRead{ID: id, Number: n, Parent: "organization", Policy: policy, Accounts: gcp.AccountsRead{Complete: true, Items: []gcp.ServiceAccount{}, Reads: []gcp.Read{gcpRead("g1" + n)}}}
		gcpLists(&p, "g2"+n, []gcp.Firewall{}, []gcp.Instance{}, []gcp.SQLInstance{})
		return p
	}
	folder := gcp.PolicyRead{Level: "gcp:folders/7", Read: gcp.Read{RequestID: "g000011", Decision: "sent", Status: 403, Reason: "insufficient_permission:resourcemanager.folders.getIamPolicy", Sent: true}}
	return gcp.Evidence{Binding: gcp.Binding{Organization: "123456789012", State: "ACTIVE", Read: gcpRead("g000001")},
		Projects: gcp.Population[gcp.Project]{Complete: true, Items: []gcp.Project{{ID: "example-prod", Number: "1", Parent: "organizations/123456789012", State: "ACTIVE"},
			{ID: "example-dev", Number: "3", Parent: "organizations/123456789012", State: "ACTIVE"}, {ID: "example-team", Number: "4", Parent: "folders/7", State: "ACTIVE"}}},
		Folders:  gcp.Population[gcp.Folder]{Complete: true, Items: []gcp.Folder{{ID: "7", Parent: "organizations/123456789012", State: "ACTIVE"}}},
		Excluded: 1,
		Check: &gcp.Checked{
			Organization: func() *gcp.PolicyRead {
				p := gcpPolicy("gcp:organizations/123456789012", "g000010", gcp.IAMBinding{Role: "roles/viewer", Members: []string{"allAuthenticatedUsers"}},
					gcp.IAMBinding{Role: "roles/owner", Members: []string{"group:cloud-admins@example.com"}})
				return &p
			}(),
			Folders: []gcp.PolicyRead{folder},
			Projects: []gcp.ProjectRead{
				project("example-prod", "1", gcpPolicy("gcp:example-prod", "g000012", gcp.IAMBinding{Role: "roles/editor", Members: []string{"serviceAccount:app@example-prod.iam.gserviceaccount.com"}})),
				project("example-dev", "3", gcpPolicy("gcp:example-dev", "g000013")),
				project("example-team", "4", gcpPolicy("gcp:example-team", "g000014", gcp.IAMBinding{Role: "roles/viewer", Members: []string{"user:intern@gmail.com"}})),
			},
			Selection: finding.Selection{Kind: "projects", Unit: "projects", Read: 3, InScope: 3, Budget: gcp.RequestBudget, Spent: 14}},
	}
}

// gcpInventoryOnly is a bound root whose Check never ran: the cloud, data
// and logging rows say no GCP control was assessed.
func gcpInventoryOnly(t *testing.T) Input {
	in := gcpProjectRoot(t)
	a := &in.Assets[0]
	a.Judged, a.Coverage, a.InventoryNotes = nil, nil, a.InventoryNotes[:2]
	return in
}

func TestGCPInventoryClaimsNoControl(t *testing.T) {
	for _, mk := range []func(*testing.T) Input{gcpInventoryOnly} {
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
			a.Judged, a.Coverage, a.InventoryNotes = nil, nil, a.InventoryNotes[:2]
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

// The IAM rules' findings, coverage and notes through the report: a
// declared project under an organization owns its finding, groups and
// refused levels leave their sub-items partial, and the rows that no GCP
// rule feeds say so without claiming the root was inventory only.
func TestGCPJudgmentsReachTheReport(t *testing.T) {
	r := build(gcpProjectRoot(t))
	validate(t, schema(t), r)
	got := map[string]string{}
	for _, f := range r.Findings {
		got[f.ID+" "+*f.Key.Subject] = f.Severity
	}
	want := map[string]string{
		"gcp.project_without_organization gcp:example-prod":                                                    "high",
		"gcp.public_binding gcp:example-prod":                                                                  "high",
		"gcp.sa_editor gcp:example-prod/members/serviceAccount:111-compute@developer.gserviceaccount.com":      "high",
		"gcp.firewall_admin_port_open gcp:example-prod/firewalls/default-allow-ssh":                            "medium",
		"gcp.sql_public_authorized_networks gcp:example-prod/sql/main":                                         "high",
		"gcp.sql_backups_disabled gcp:example-prod/sql/main":                                                   "medium",
		"gcp.sa_key_user_managed gcp:example-prod/serviceAccounts/deploy@example-prod.iam.gserviceaccount.com": "medium",
		"identity.unexpected_admin bob.dev@gmail.com":                                                          "medium",
		"identity.external_admin bob.dev@gmail.com":                                                            "medium",
		"gcp.bucket_public gcp:example-prod/buckets/example-exports":                                           "high",
		"gcp.audit_logs_excluded gcp:example-prod/sinks/_default/exclusions/drop-reads":                        "medium",
		"gcp.data_access_logs_off gcp:example-prod":                                                            "low",
	}
	if fmt.Sprint(got) != fmt.Sprint(want) || r.Exit.Code != 1 {
		t.Fatalf("%v exit %d", got, r.Exit.Code)
	}
	cloud := row(t, r, string(finding.AreaCloud))
	if cloud.Mark != "partial" || slices.ContainsFunc(cloud.NotJudged, func(i FixedItem) bool {
		return i.ID == "cloud.admin_service_accounts" || i.ID == "cloud.keys" || i.ID == "cloud.databases" || i.ID == "cloud.firewall" || i.ID == "cloud.public_storage"
	}) {
		t.Fatalf("%+v", cloud)
	}
	// The firewall group stays partial: hierarchical policies are not read.
	for _, si := range cloud.SubItems {
		if si.Name == "Network firewall rules open to the whole internet" && (si.Mark != "partial" || !slices.ContainsFunc(si.Reasons, func(rd ReasonDetail) bool { return rd.Reason == "unavailable:hierarchical_firewall" })) {
			t.Fatalf("%+v", si)
		}
	}
	// Backups of Cloud SQL and the declared backup bucket feed the data
	// row; the backups item stays on its fixed list (what a backup holds
	// and whether it restores are not read).
	if rw := row(t, r, string(finding.AreaData)); rw.Mark != "partial" || !slices.ContainsFunc(rw.NotJudged, func(i FixedItem) bool { return i.ID == "data.backups" }) {
		t.Fatalf("data: %+v", rw)
	}
	// The audit log rules feed the logging row: cloud audit logs leave its
	// fixed list; the project has no parent, so nothing is inherited.
	if rw := row(t, r, string(finding.AreaLogging)); rw.Mark == "not_assessed" || slices.ContainsFunc(rw.NotJudged, func(i FixedItem) bool { return i.ID == "logging.cloud_audit" }) {
		t.Fatalf("logging: %+v", rw)
	}
	org := build(gcpOrganizationRoot(t))
	validate(t, schema(t), org)
	owners := map[string]string{}
	for _, f := range org.Findings {
		owners[f.ID] = f.Key.Asset
	}
	if owners["gcp.sa_editor"] != "cloud:gcp:example-prod" || owners["gcp.public_binding"] != "cloud:gcp:organizations/123456789012" || owners["gcp.personal_account_member"] != "cloud:gcp:organizations/123456789012" {
		t.Fatal(owners)
	}
	if _, ok := org.Exit.Thresholds["cloud:gcp:example-prod"]; !ok {
		t.Fatal(org.Exit.Thresholds)
	}
	identity := row(t, org, string(finding.AreaIdentity))
	var text bytes.Buffer
	if err := WriteText(&text, org, Options{Verbose: 1}); err != nil {
		t.Fatal(err)
	}
	if identity.Mark != "partial" || !strings.Contains(text.String(), "role is held by a group") {
		t.Fatalf("%+v\n%s", identity, text.String())
	}
	// A personal account fired, but the folder's policy was refused: the
	// group is never "assessed" over a level not read.
	for _, si := range identity.SubItems {
		if si.Asset == "cloud:gcp:organizations/123456789012" && si.Mark == "assessed" {
			t.Fatalf("%s assessed over a refused folder policy: %+v", si.Name, si)
		}
	}
}

// A budget cut: Check read one project of three. Every group carries the
// selection, nothing over the root is disproved, and the asset is
// incomplete.
func TestGCPBudgetCutReachesTheReport(t *testing.T) {
	in := gcpOrganizationRoot(t)
	a := &in.Assets[0]
	e := gcpOrgEvidence()
	e.Check.Projects = e.Check.Projects[:1]
	e.Check.Cut = "limit_reached"
	e.Check.Selection = finding.Selection{Kind: "projects", Unit: "projects", Read: 1, InScope: 3, Budget: gcp.RequestBudget, Spent: gcp.RequestBudget,
		Tiers: []finding.SelectionTier{{Basis: "declared assets", Source: "assets", Count: 1}}, Fallback: "the rest, by project id"}
	a.Status, a.Reason, a.Detail = "incomplete", e.Outcome().Reason, e.Outcome().Detail
	a.Judged, a.Coverage, a.InventoryNotes = nil, nil, a.InventoryNotes[:2]
	gcpWith(a, e, gcp.Context{Declared: map[string]string{"example-prod": "cloud:gcp:example-prod"}})
	in = graded(in)
	r := build(in)
	validate(t, schema(t), r)
	for _, j := range a.Judged {
		if j.Verdict == "disproved" && j.Subject.Key == "" {
			t.Fatalf("%s disproved over a cut population", j.ID)
		}
	}
	cloud := row(t, r, string(finding.AreaCloud))
	cut := 0
	for _, si := range cloud.SubItems {
		if si.Population != nil && si.Population.Selection != nil {
			cut++
			if si.Mark == "assessed" || si.Population.Read != 1 || si.Population.InScope != 3 {
				t.Fatalf("%+v", si)
			}
		}
	}
	var text bytes.Buffer
	if err := WriteText(&text, r, Options{Verbose: 1}); err != nil {
		t.Fatal(err)
	}
	if cut != 5 || r.Exit.Code != 2 || !strings.Contains(text.String(), "1 of 3 projects") {
		t.Fatalf("%d cut sub-items, exit %d\n%s", cut, r.Exit.Code, text.String())
	}
}

// Every Cloud SQL list read whole and empty: the database groups are not
// applicable and say why, in the JSON sub-item and on the row.
func TestGCPNoCloudSQLInstanceIsSaid(t *testing.T) {
	r := build(gcpOrganizationRoot(t))
	validate(t, schema(t), r)
	const want = "Google listed no Cloud SQL instance in 3 projects."
	for _, area := range []finding.Area{finding.AreaCloud, finding.AreaData} {
		rw := row(t, r, string(area))
		if !slices.ContainsFunc(rw.SubItems, func(si SubItem) bool { return si.Mark == "not_applicable" && si.Detail == want }) {
			t.Fatalf("%s: %+v", area, rw.SubItems)
		}
	}
	var b bytes.Buffer
	if err := WriteText(&b, r, Options{}); err != nil {
		t.Fatal(err)
	}
	if strings.Count(b.String(), want) != 2 {
		t.Fatal(b.String())
	}
}

// A Workspace tenant beside a GCP root: only the GCP root's audit log plan
// judges the logging row; the tenant feeds it with none and is never said
// to have been judged there.
func TestGCPLoggingRowIsNotWorkspaces(t *testing.T) {
	in := gcpProjectRoot(t)
	ws := workspaceIdentityReport(t)
	in.Assets = append(in.Assets, ws.Assets...)
	r := build(in)
	rw := row(t, r, string(finding.AreaLogging))
	for _, si := range rw.SubItems {
		if si.Asset != "cloud:gcp:example-prod" {
			t.Fatalf("%s judged logging: %+v", si.Asset, si)
		}
	}
	// "cloud audit logs" stays on the list: not every asset feeding the
	// row judges it (the shared rule of Builds, conservative).
	if !slices.ContainsFunc(rw.NotJudged, func(i FixedItem) bool { return i.ID == "logging.workspace_alerts" }) || len(rw.Reasons) != 0 {
		t.Fatalf("%+v", rw)
	}
}

// A listed administrator beside a whole domain holding Owner: alice is
// disproved, but which accounts of the domain are expected was not judged,
// so identity.unexpected_admin is not complete on the asset, and a run
// compared with an earlier one cannot call another holder's finding fixed.
func TestGCPDomainHolderKeepsUnexpectedAdminIncomplete(t *testing.T) {
	// A group, whose members are not read, keeps it incomplete the same
	// way, through its own abstention.
	for _, member := range []string{"domain:example.com", "group:ops@example.com"} {
		t.Run(member, func(t *testing.T) { unexpectedAdminBeside(t, member) })
	}
}

func unexpectedAdminBeside(t *testing.T, member string) {
	const asset = "cloud:gcp:example-prod"
	a := AssetInput{Name: "prod", ID: asset, Kind: "cloud", Root: true, Status: "collected", Collector: "gcp", Label: "GCP", InventoryRead: true}
	e := gcp.Evidence{Binding: gcp.Binding{Project: "example-prod", Number: "111", Parent: "none", State: "ACTIVE", Read: gcpRead("g000001")},
		Projects: gcp.Population[gcp.Project]{Complete: true}, Folders: gcp.Population[gcp.Folder]{Complete: true},
		Check: &gcp.Checked{Projects: []gcp.ProjectRead{{ID: "example-prod", Number: "111", Parent: "none",
			Policy: gcpPolicy("gcp:example-prod", "g000002", gcp.IAMBinding{Role: "roles/owner", Members: []string{"user:alice@example.com", member}})}},
			Selection: finding.Selection{Kind: "projects", Unit: "projects", Read: 1, InScope: 1, Budget: gcp.RequestBudget, Spent: 2}}}
	gcpWith(&a, e, gcp.Context{People: []gcp.Person{{Handle: "alice", Addresses: []string{"alice@example.com"}, Kind: "employee"}}, ExpectedAdmins: []string{"alice"}, AdminsDeclared: true})
	r := build(gcpInput(a))
	i := slices.IndexFunc(r.Assessments, func(as Assessment) bool { return as.ID == finding.IDIdentityUnexpectedAdmin && as.Asset == asset })
	if i < 0 {
		t.Fatal("no identity.unexpected_admin assessment")
	}
	if as := r.Assessments[i]; as.Complete || as.Reason == "" {
		t.Fatalf("complete over a domain whose accounts were not judged: %+v", as)
	}
}
