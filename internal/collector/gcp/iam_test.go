package gcp

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/b87/scheck/internal/engagement/gate"
	"github.com/b87/scheck/internal/finding"
	"github.com/b87/scheck/internal/policy"
)

// The IAM rules over typed evidence Check gathered through a fake sender
// (docs/spec/gcp-collector.md, "Rules"): each fires, is disproved and
// abstains, an incomplete population never disproves, and Google's service
// agents and deleted members never fire.

var readAt = time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)

// world is what a fake Google answers, by op and parameter.
type world struct {
	policies map[string]string // level (project id, folders/n, organization) -> body
	accounts map[string]string // project -> body
	keys     map[string]string // email -> body
	// lists are the step 3 lists, by "op project", each a kept item array
	// (the gate's projection); an absent one is an empty list.
	lists  map[string]string
	pops   map[string]*gate.Population // op key -> population other than whole
	status map[string]int              // op key -> status other than 200
	// reasons are the gate's reason for a status other than 200, by op key.
	reasons map[string]string
	redact  map[string]bool // op key -> answer carries a redaction hit
	sent    []string
}

func (w *world) Send(_ context.Context, r gate.Request) gate.Result {
	key := r.Op
	var body string
	project := r.Params["project"]
	if project == "" {
		// A project root's reads name no project: the gate binds it.
		project = "example-prod"
	}
	switch r.Op {
	case OpProjectIAM:
		key += " " + project
		body = w.policies[project]
	case OpFolderIAM:
		key += " " + r.Params["folder"]
		body = w.policies["folders/"+r.Params["folder"]]
	case OpOrganizationIAM:
		body = w.policies["organization"]
	case OpServiceAccounts:
		key += " " + project
		body = w.accounts[project]
		if body == "" {
			body = "[]"
		}
	case OpServiceAccountKeys:
		key += " " + r.Params["service_account"]
		body = w.keys[r.Params["service_account"]]
		if body == "" {
			body = "[]"
		}
	case OpBucketIAM:
		key += " " + r.Params["bucket"]
		body = w.policies["bucket "+r.Params["bucket"]]
		if body == "" {
			body = "{}"
		}
	case OpOrgPolicyPAP:
		key += " " + project
		body = w.lists[key]
	case OpFirewalls, OpInstances, OpForwardingRules, OpSQLInstances, OpBuckets, OpLoggingSinks, OpLoggingExclusions:
		// A list with a "<key> page2" entry is served in two pages.
		key += " " + project
		body = w.lists[key]
		if r.NextOf != "" {
			body = w.lists[key+" page2"]
		}
		if body == "" {
			body = "[]"
		}
	}
	w.sent = append(w.sent, key)
	status := 200
	if s, ok := w.status[key]; ok {
		status = s
	}
	res := gate.Result{Decision: "sent", Sent: true, RequestID: fmt.Sprintf("g%03d", len(w.sent)),
		Response: &gate.Response{Status: status, Body: []byte(body), CollectedAt: readAt}}
	if status != 200 {
		res.Reason = "insufficient_permission:resourcemanager.projects.getIamPolicy"
		if why, ok := w.reasons[key]; ok {
			res.Decision, res.Reason = why, why
		}
		res.Response.Body = nil
	}
	switch r.Op {
	case OpServiceAccounts, OpServiceAccountKeys, OpFirewalls, OpInstances, OpForwardingRules, OpSQLInstances, OpBuckets, OpLoggingSinks, OpLoggingExclusions:
		res.Response.Population = &gate.Population{}
		if p := w.pops[key]; p != nil {
			res.Response.Population = p
		}
		if _, paged := w.lists[key+" page2"]; paged && r.NextOf == "" {
			res.Response.Population = &gate.Population{More: true}
		}
	}
	if w.redact[key] {
		res.Response.Redactions = []policy.Hit{{Rule: "operator", Bytes: 8}}
	}
	return res
}

func projectRoot(parent string) Evidence {
	return Evidence{Binding: Binding{Project: "example-prod", Number: "111", Parent: parent, State: "ACTIVE", Read: Read{RequestID: "g000"}},
		Projects: Population[Project]{Complete: true}, Folders: Population[Folder]{Complete: true}}
}

func orgRoot(projects ...string) Evidence {
	e := Evidence{Binding: Binding{Organization: "42", State: "ACTIVE"}, Projects: Population[Project]{Complete: true}, Folders: Population[Folder]{Complete: true,
		Items: []Folder{{ID: "7", Parent: "organizations/42", State: "ACTIVE"}}}}
	for i, p := range projects {
		e.Projects.Items = append(e.Projects.Items, Project{ID: p, Number: fmt.Sprint(i + 1), Parent: "organizations/42", State: "ACTIVE"})
	}
	return e
}

func checked(t *testing.T, e Evidence, w *world, c Context) Evidence {
	t.Helper()
	return CollectProjects(context.Background(), w, Target{Asset: "cloud:gcp:example-prod", Stage: "check"}, e, Select(e, "asset", c))
}

// verdicts are the judgments of one id, by subject key.
func verdicts(js []finding.Judgment, id string) map[string]finding.Judgment {
	out := map[string]finding.Judgment{}
	for _, j := range js {
		if j.ID == id {
			out[j.Subject.Key] = j
		}
	}
	return out
}

func one(t *testing.T, js []finding.Judgment, id, key, verdict, reason string) finding.Judgment {
	t.Helper()
	j, ok := verdicts(js, id)[key]
	if !ok {
		t.Fatalf("no %s on %q in %v", id, key, verdicts(js, id))
	}
	if j.Verdict != verdict || j.Reason != reason {
		t.Fatalf("%s on %q: %s %q, want %s %q (%s)", id, key, j.Verdict, j.Reason, verdict, reason, j.Excerpt)
	}
	return j
}

func policyOf(bindings ...string) string {
	return `{"bindings":[` + strings.Join(bindings, ",") + `]}`
}

func bind(role string, members ...string) string {
	return `{"role":"` + role + `","members":["` + strings.Join(members, `","`) + `"]}`
}

func conditional(role, expr string, members ...string) string {
	return `{"role":"` + role + `","members":["` + strings.Join(members, `","`) + `"],"condition":{"expression":` + fmt.Sprintf("%q", expr) + `}}`
}

func TestPublicBindings(t *testing.T) {
	const level = "gcp:example-prod"
	cases := []struct {
		name, policy          string
		admin, other          string
		adminReason, otherWhy string
	}{
		{"owner to anyone", policyOf(bind("roles/owner", "allUsers")), fired, disproved, "", ""},
		{"predefined admin to any Google account", policyOf(bind("roles/storage.admin", "allAuthenticatedUsers")), fired, disproved, "", ""},
		{"invoker to anyone", policyOf(bind("roles/run.invoker", "allUsers")), disproved, fired, "", ""},
		{"custom role is never control", policyOf(bind("projects/example-prod/roles/deployer", "allUsers")), disproved, fired, "", ""},
		{"nobody public", policyOf(bind("roles/viewer", "user:a@example.com")), disproved, disproved, "", ""},
		{"no bindings at all", `{}`, disproved, disproved, "", ""},
		{"expired grant", policyOf(conditional("roles/owner", `request.time < timestamp("2025-01-01T00:00:00Z")`, "allUsers")), disproved, disproved, "", ""},
		{"expiry not passed", policyOf(conditional("roles/owner", `request.time < timestamp("2027-01-01T00:00:00Z")`, "allUsers")), fired, disproved, "", ""},
		{"condition not interpreted", policyOf(conditional("roles/owner", `resource.name.startsWith("x")`, "allUsers")), abstained, disproved, reasonCondition, ""},
		{"unrecognized binding", `{"bindings":[{"role":7}]}`, abstained, abstained, reasonEvidence, reasonEvidence},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := &world{policies: map[string]string{"example-prod": tc.policy}}
			js := Judge(checked(t, projectRoot("none"), w, Context{}), "asset", Context{})
			one(t, js, IDPublicAdminBinding, level, tc.admin, tc.adminReason)
			one(t, js, IDPublicBinding, level, tc.other, tc.otherWhy)
		})
	}
	// A refused policy read abstains with Google's reason.
	w := &world{status: map[string]int{OpProjectIAM + " example-prod": 403}}
	js := Judge(checked(t, projectRoot("none"), w, Context{}), "asset", Context{})
	one(t, js, IDPublicBinding, level, abstained, "insufficient_permission:resourcemanager.projects.getIamPolicy")
	// A redacted policy may fire on what is legible, never disprove.
	w = &world{policies: map[string]string{"example-prod": policyOf(bind("roles/run.invoker", "allUsers"))}, redact: map[string]bool{OpProjectIAM + " example-prod": true}}
	js = Judge(checked(t, projectRoot("none"), w, Context{}), "asset", Context{})
	one(t, js, IDPublicBinding, level, fired, "")
	one(t, js, IDPublicAdminBinding, level, abstained, reasonEvidence)
}

func TestServiceAccountRoles(t *testing.T) {
	compute := "serviceAccount:111-compute@developer.gserviceaccount.com"
	agent := "serviceAccount:111@cloudservices.gserviceaccount.com"
	sa := "gcp:example-prod/members/serviceAccount:"
	w := &world{policies: map[string]string{"example-prod": policyOf(
		bind("roles/owner", "serviceAccount:CI@example-prod.iam.gserviceaccount.com", "deleted:serviceAccount:old@example-prod.iam.gserviceaccount.com?uid=1"),
		conditional("roles/editor", `resource.type == "x"`, compute),
		bind("roles/editor", compute, agent, "serviceAccount:service-111@gcp-sa-cloudbuild.iam.gserviceaccount.com"),
		conditional("roles/editor", `request.time < timestamp("2025-01-01T00:00:00Z")`, "serviceAccount:gone@example-prod.iam.gserviceaccount.com"),
		conditional("roles/editor", `request.time < timestamp("2027-01-01T00:00:00Z") && true`, "serviceAccount:odd@example-prod.iam.gserviceaccount.com"),
	)}}
	js := Judge(checked(t, projectRoot("none"), w, Context{}), "asset", Context{})
	one(t, js, IDSAOwner, sa+"ci@example-prod.iam.gserviceaccount.com", fired, "")
	// A conditional grant listed first does not hide the unconditional one.
	j := one(t, js, IDSAEditor, sa+"111-compute@developer.gserviceaccount.com", fired, "")
	// Every instance list was read whole and none runs as it: no raise and
	// nothing left unread.
	if !strings.Contains(j.Excerpt, "default compute service account") || len(j.NotChecked) != 0 || len(j.Attributes) != 0 {
		t.Fatalf("%+v", j)
	}
	// A running VM with the cloud-platform scope raises it; one with the
	// default narrow scopes, or a stopped one, does not.
	vm := func(name, status, scope string) string {
		return `{"name":"` + name + `","zone":"https://www.googleapis.com/compute/v1/projects/example-prod/zones/europe-west1-b","status":"` + status + `",` +
			`"networkInterfaces":[{"network":"https://www.googleapis.com/compute/v1/projects/example-prod/global/networks/default"}],` +
			`"serviceAccounts":[{"email":"111-compute@developer.gserviceaccount.com","scopes":["` + scope + `"]}]}`
	}
	for _, tc := range []struct {
		vms   string
		raise bool
	}{
		{vm("web", "RUNNING", cloudPlatformScope), true},
		{vm("web", "RUNNING", "https://www.googleapis.com/auth/devstorage.read_only"), false},
		{vm("web", "TERMINATED", cloudPlatformScope), false},
	} {
		w.lists = map[string]string{OpInstances + " example-prod": "[" + tc.vms + "]"}
		j := one(t, Judge(checked(t, projectRoot("none"), w, Context{}), "asset", Context{}), IDSAEditor, sa+"111-compute@developer.gserviceaccount.com", fired, "")
		if j.Has("runs_workload") != tc.raise || tc.raise && !strings.Contains(j.Attributes[0].Ref.Excerpt, "web in example-prod (RUNNING) runs as") {
			t.Fatalf("%s: %+v", tc.vms, j)
		}
	}
	// An instance whose state or service accounts were not read may run as
	// the account: not applied, and said so.
	for _, vms := range []string{vm("web", "PENDING_STOP", cloudPlatformScope),
		strings.Replace(vm("web", "RUNNING", cloudPlatformScope), `"email":"111-compute@developer.gserviceaccount.com"`, `"email":7`, 1)} {
		w.lists = map[string]string{OpInstances + " example-prod": "[" + vms + "]"}
		j := one(t, Judge(checked(t, projectRoot("none"), w, Context{}), "asset", Context{}), IDSAEditor, sa+"111-compute@developer.gserviceaccount.com", fired, "")
		if j.Has("runs_workload") || len(j.NotChecked) != 1 || j.NotChecked[0] != notWorkload {
			t.Fatalf("%s: %+v", vms, j)
		}
	}
	// An instance list not read whole: not applied, and said so.
	w.lists = nil
	w.status = map[string]int{OpInstances + " example-prod": 403}
	j = one(t, Judge(checked(t, projectRoot("none"), w, Context{}), "asset", Context{}), IDSAEditor, sa+"111-compute@developer.gserviceaccount.com", fired, "")
	if j.Has("runs_workload") || len(j.NotChecked) != 1 || j.NotChecked[0] != notWorkload {
		t.Fatalf("%+v", j)
	}
	w.status = nil
	one(t, js, IDSAEditor, sa+"odd@example-prod.iam.gserviceaccount.com", abstained, reasonCondition)
	for _, j := range js {
		for _, never := range []string{"cloudservices", "gcp-sa-", "old@", "gone@"} {
			if strings.Contains(j.Subject.Key, never) {
				t.Fatalf("%s judged %s", j.ID, j.Subject.Key)
			}
		}
	}
	// Nobody but service agents: disproved for the level.
	w = &world{policies: map[string]string{"example-prod": policyOf(bind("roles/editor", agent))}}
	js = Judge(checked(t, projectRoot("none"), w, Context{}), "asset", Context{})
	one(t, js, IDSAOwner, "gcp:example-prod", disproved, "")
	one(t, js, IDSAEditor, "gcp:example-prod", disproved, "")
	// A redacted policy never disproves.
	w.redact = map[string]bool{OpProjectIAM + " example-prod": true}
	js = Judge(checked(t, projectRoot("none"), w, Context{}), "asset", Context{})
	one(t, js, IDSAEditor, "gcp:example-prod", abstained, reasonEvidence)
}

func TestPeopleWithPrimitiveRoles(t *testing.T) {
	c := Context{People: []Person{{Handle: "alice", Addresses: []string{"alice@example.com"}, Kind: "employee"}, {Handle: "carol", Addresses: []string{"carol@agency.example"}, Kind: "contractor"}}}
	w := &world{policies: map[string]string{"example-prod": policyOf(
		bind("roles/owner", "user:Alice@example.com", "user:carol@agency.example", "user:stranger@example.com", "group:ops@example.com", "domain:example.com", "deleted:user:old@example.com?uid=9"),
		conditional("roles/editor", `x == 1`, "user:maybe@example.com"),
	)}}
	e := checked(t, projectRoot("organization"), w, c)
	js := Judge(e, "asset", c)
	one(t, js, finding.IDIdentityUnexpectedAdmin, "alice@example.com", abstained, reasonAdminsUndeclared)
	one(t, js, finding.IDIdentityUnattributedAdmin, "alice@example.com", disproved, "")
	one(t, js, finding.IDIdentityExternalAdmin, "alice@example.com", disproved, "")
	one(t, js, finding.IDIdentityExternalAdmin, "carol@agency.example", fired, "")
	one(t, js, finding.IDIdentityUnattributedAdmin, "stranger@example.com", fired, "")
	one(t, js, finding.IDIdentityExternalAdmin, "stranger@example.com", abstained, reasonPeopleUndeclared)
	one(t, js, finding.IDIdentityUnattributedAdmin, "group:ops@example.com", abstained, reasonGroup)
	j := one(t, js, finding.IDIdentityUnattributedAdmin, "domain:example.com", fired, "")
	if len(j.Attributes) != 1 || j.Attributes[0].Name != "whole_domain" || !strings.Contains(j.Excerpt, "Every account in example.com") {
		t.Fatalf("%+v", j)
	}
	one(t, js, finding.IDIdentityUnattributedAdmin, "maybe@example.com", abstained, reasonCondition)
	if _, ok := verdicts(js, finding.IDIdentityUnattributedAdmin)["old@example.com?uid=9"]; ok {
		t.Fatal("a deleted member was judged")
	}
	if j := one(t, js, finding.IDIdentityExternalAdmin, "carol@agency.example", fired, ""); j.Subject.Person != "carol" {
		t.Fatalf("%+v", j.Subject)
	}
	// Declared expected administrators (a later step's declaration): fired
	// and disproved by handle.
	c.AdminsDeclared, c.ExpectedAdmins = true, []string{"alice"}
	js = Judge(e, "asset", c)
	one(t, js, finding.IDIdentityUnexpectedAdmin, "alice@example.com", disproved, "")
	one(t, js, finding.IDIdentityUnexpectedAdmin, "carol@agency.example", fired, "")
	// No people context: unattributed abstains.
	js = Judge(e, "asset", Context{})
	one(t, js, finding.IDIdentityUnattributedAdmin, "stranger@example.com", abstained, reasonPeopleUndeclared)
	// Nobody holds Owner or Editor over every level read whole: disproved.
	w = &world{policies: map[string]string{"example-prod": policyOf(bind("roles/viewer", "user:alice@example.com"))}}
	js = Judge(checked(t, projectRoot("none"), w, c), "asset", c)
	one(t, js, finding.IDIdentityUnattributedAdmin, "", disproved, "")
	// The same without a people address: Plan said it will not be judged,
	// so it abstains even though nobody holds a role.
	js = Judge(checked(t, projectRoot("none"), w, Context{}), "asset", Context{})
	one(t, js, finding.IDIdentityUnattributedAdmin, "", abstained, reasonPeopleUndeclared)
	// Notes: the deleted binding, the group, and who holds the roles.
	notes := Notes(e, "cloud:gcp:example-prod", Context{})
	var all []string
	for _, n := range notes {
		all = append(all, n.Detail)
	}
	text := strings.Join(all, "\n")
	for _, want := range []string{"roles/owner on gcp:example-prod is still granted to a deleted account (user:old@example.com?uid=9)", "ops@example.com (roles/owner on gcp:example-prod)",
		"These accounts hold Owner or Editor in gcp:example-prod: every account in example.com (roles/owner on gcp:example-prod); alice@example.com"} {
		if !strings.Contains(text, want) {
			t.Fatalf("no %q in\n%s", want, text)
		}
	}
}

func TestPersonalAccountsAndProjectsWithoutOrganization(t *testing.T) {
	policy := policyOf(bind("roles/owner", "user:Bob.Dev@gmail.com"), bind("roles/viewer", "user:eve@googlemail.com"))
	w := &world{policies: map[string]string{"example-prod": policy}}
	// With an organization: a personal account stands out.
	js := Judge(checked(t, projectRoot("organization"), w, Context{}), "asset", Context{})
	j := one(t, js, IDPersonalAccountMember, "bob.dev@gmail.com", fired, "")
	if len(j.Attributes) != 1 || j.Attributes[0].Name != "primitive_role" {
		t.Fatalf("%+v", j)
	}
	if j := one(t, js, IDPersonalAccountMember, "eve@googlemail.com", fired, ""); len(j.Attributes) != 0 {
		t.Fatalf("%+v", j)
	}
	one(t, js, IDProjectWithoutOrganization, "gcp:example-prod", disproved, "")
	// Without one: the project carries it, raised for a personal Owner.
	w = &world{policies: map[string]string{"example-prod": policy}}
	js = Judge(checked(t, projectRoot("none"), w, Context{}), "asset", Context{})
	one(t, js, IDPersonalAccountMember, "bob.dev@gmail.com", disproved, "")
	j = one(t, js, IDProjectWithoutOrganization, "gcp:example-prod", fired, "")
	if len(j.Attributes) != 1 || j.Attributes[0].Name != "personal_owner" || !strings.Contains(j.Excerpt, "user:bob.dev@gmail.com") {
		t.Fatalf("%+v", j)
	}
	// An unknown parent abstains both.
	js = Judge(checked(t, projectRoot(""), &world{policies: map[string]string{"example-prod": policy}}, Context{}), "asset", Context{})
	one(t, js, IDProjectWithoutOrganization, "gcp:example-prod", abstained, reasonEvidence)
	one(t, js, IDPersonalAccountMember, "bob.dev@gmail.com", abstained, reasonEvidence)
	// None, over a whole read: disproved.
	js = Judge(checked(t, projectRoot("none"), &world{policies: map[string]string{"example-prod": `{}`}}, Context{}), "asset", Context{})
	one(t, js, IDPersonalAccountMember, "", disproved, "")
	// Under an organization or folder, a role granted above is inherited
	// and not read: nothing over the root is disproved.
	for _, parent := range []string{"organization", "folder"} {
		js = Judge(checked(t, projectRoot(parent), &world{policies: map[string]string{"example-prod": `{}`}}, Context{}), "asset", Context{})
		one(t, js, IDPersonalAccountMember, "", abstained, reasonInherited)
	}
}

// A project root under an organization: the person the root's entry lists
// is disproved, but the whole root is not, since Owner granted above is
// inherited unread. Otherwise scheck diff would call an earlier unexpected
// Owner fixed when the grant moved to the organization.
func TestUnexpectedAdminAbstainsOverAProjectRootsInheritedRoles(t *testing.T) {
	c := Context{AdminsDeclared: true, ExpectedAdmins: []string{"alice"},
		People: []Person{{Handle: "alice", Addresses: []string{"alice@example.com"}, Kind: "employee"}}}
	w := &world{policies: map[string]string{"example-prod": policyOf(bind("roles/owner", "user:alice@example.com"))}}
	for _, parent := range []string{"organization", "folder", ""} {
		js := Judge(checked(t, projectRoot(parent), w, c), "asset", c)
		one(t, js, finding.IDIdentityUnexpectedAdmin, "alice@example.com", disproved, "")
		j := noSubject(t, js, finding.IDIdentityUnexpectedAdmin)
		if j.Verdict != abstained || j.Reason != reasonInherited {
			t.Fatalf("parent %q: %+v", parent, j)
		}
	}
	// With no parent there is nothing above: the root is decided.
	js := Judge(checked(t, projectRoot("none"), w, c), "asset", c)
	if _, ok := verdicts(js, finding.IDIdentityUnexpectedAdmin)[""]; ok {
		t.Fatalf("a root judgment with nothing above: %+v", js)
	}
}

func TestServiceAccountKeys(t *testing.T) {
	const deploy = "deploy@example-prod.iam.gserviceaccount.com"
	key := func(id, after, before string, disabled string) string {
		s := `{"name":"projects/example-prod/serviceAccounts/` + deploy + `/keys/` + id + `","keyType":"USER_MANAGED","validAfterTime":"` + after + `"`
		if before != "" {
			s += `,"validBeforeTime":"` + before + `"`
		}
		if disabled != "" {
			s += `,"disabled":` + disabled
		}
		return s + "}"
	}
	subject := "gcp:example-prod/serviceAccounts/" + deploy
	run := func(accounts, keys string, policy string) []finding.Judgment {
		w := &world{policies: map[string]string{"example-prod": policy}, accounts: map[string]string{"example-prod": accounts}, keys: map[string]string{deploy: keys}}
		return Judge(checked(t, projectRoot("organization"), w, Context{}), "asset", Context{})
	}
	live := `[{"email":"` + deploy + `","disabled":false}]`
	none := policyOf(bind("roles/viewer", "user:a@example.com"))
	j := one(t, run(live, "["+key("k2", "2026-11-01T00:00:00Z", "", "false")+","+key("k1", "2024-03-02T10:00:00Z", "9999-12-31T23:59:59Z", "false")+"]", none), IDSAKeyUserManaged, subject, fired, "")
	if !strings.Contains(j.Excerpt, "2 usable user-managed keys: key k1, created 2024-03-02, 1,011 days before the key read of 2026-12-08; key k2") || len(j.Attributes) != 0 {
		t.Fatalf("%+v", j)
	}
	// A control role on a policy read raises it.
	j = one(t, run(live, "["+key("k1", "2024-03-02T10:00:00Z", "", "false")+"]", policyOf(bind("roles/iam.serviceAccountTokenCreator", "serviceAccount:"+deploy))), IDSAKeyUserManaged, subject, fired, "")
	if len(j.Attributes) != 1 || j.Attributes[0].Name != "privileged_account" {
		t.Fatalf("%+v", j)
	}
	one(t, run(live, "[]", none), IDSAKeyUserManaged, subject, disproved, "")
	one(t, run(live, "["+key("k1", "2024-03-02T10:00:00Z", "2025-01-01T00:00:00Z", "false")+","+key("k2", "2024-03-02T10:00:00Z", "", "true")+"]", none), IDSAKeyUserManaged, subject, disproved, "")
	one(t, run(`[{"email":"`+deploy+`","disabled":true}]`, "", none), IDSAKeyUserManaged, subject, disproved, "")
	// Google leaving disabled out means false (absentMeans): an active key
	// fires, and an account without it has its keys read.
	one(t, run(live, "["+key("k1", "2024-03-02T10:00:00Z", "", "")+"]", none), IDSAKeyUserManaged, subject, fired, "")
	w := &world{policies: map[string]string{"example-prod": none}, accounts: map[string]string{"example-prod": `[{"email":"` + deploy + `"}]`},
		keys: map[string]string{deploy: "[" + key("k1", "2024-03-02T10:00:00Z", "", "false") + "]"}}
	js := Judge(checked(t, projectRoot("organization"), w, Context{}), "asset", Context{})
	if !slices.Contains(w.sent, OpServiceAccountKeys+" "+deploy) {
		t.Fatalf("the keys of an account without disabled were not read: %v", w.sent)
	}
	one(t, js, IDSAKeyUserManaged, subject, fired, "")
	// A disabled that is there but not a boolean is not recognized: never
	// "no key", never a verdict on the key.
	for _, bad := range []string{`"x"`, `null`} {
		one(t, run(live, "["+key("k1", "2024-03-02T10:00:00Z", "", bad)+"]", none), IDSAKeyUserManaged, subject, abstained, reasonEvidence)
		one(t, run(`[{"email":"`+deploy+`","disabled":`+bad+`}]`, "["+key("k1", "2024-03-02T10:00:00Z", "", "false")+"]", none), IDSAKeyUserManaged, subject, abstained, reasonEvidence)
	}
	// Malformed times: created after the read.
	one(t, run(live, "["+key("k1", "2027-01-01T00:00:00Z", "", "false")+"]", none), IDSAKeyUserManaged, subject, abstained, reasonEvidence)
	// A refused account list abstains for the project; a refused key list
	// for the account.
	w = &world{policies: map[string]string{"example-prod": none}, status: map[string]int{OpServiceAccounts + " example-prod": 403}}
	js = Judge(checked(t, projectRoot("organization"), w, Context{}), "asset", Context{})
	one(t, js, IDSAKeyUserManaged, "gcp:example-prod/serviceAccounts", abstained, "insufficient_permission:resourcemanager.projects.getIamPolicy")
	w = &world{policies: map[string]string{"example-prod": none}, accounts: map[string]string{"example-prod": live}, status: map[string]int{OpServiceAccountKeys + " " + deploy: 403}}
	js = Judge(checked(t, projectRoot("organization"), w, Context{}), "asset", Context{})
	one(t, js, IDSAKeyUserManaged, subject, abstained, "insufficient_permission:resourcemanager.projects.getIamPolicy")
}

// An organization: its and its folders' policies are read before the
// projects, a declared project owns its judgments, and a budget cut leaves
// the rest unread: what was read may fire, nothing disproves over the root.
func TestOrganizationLevelsAndBudget(t *testing.T) {
	e := orgRoot("a-prod", "b-dev", "c-team")
	w := &world{policies: map[string]string{
		"organization": policyOf(bind("roles/viewer", "allAuthenticatedUsers")),
		"folders/7":    policyOf(bind("roles/owner", "user:x@gmail.com")),
		"a-prod":       `{}`, "b-dev": `{}`, "c-team": `{}`,
	}}
	c := Context{Declared: map[string]string{"c-team": "cloud:gcp:c-team"}, MattersMost: []string{"b-dev"}}
	sel := Select(e, "root", c)
	var order []string
	for _, p := range sel.Order {
		order = append(order, fmt.Sprintf("%s:%d", p.ID, p.Tier))
	}
	if strings.Join(order, " ") != "b-dev:1 c-team:3 a-prod:4" {
		t.Fatal(order)
	}
	got := CollectProjects(context.Background(), w, Target{Asset: "root", Stage: "check"}, e, sel)
	if w.sent[0] != OpOrganizationIAM || w.sent[1] != OpFolderIAM+" 7" || w.sent[2] != OpProjectIAM+" b-dev" {
		t.Fatal(w.sent)
	}
	js := Judge(got, "root", c)
	one(t, js, IDPublicBinding, "gcp:organizations/42", fired, "")
	one(t, js, IDPersonalAccountMember, "x@gmail.com", fired, "")
	if j := one(t, js, IDPublicBinding, "gcp:c-team", disproved, ""); j.Asset != "cloud:gcp:c-team" {
		t.Fatalf("owned by %s", j.Asset)
	}
	if j := one(t, js, IDPublicBinding, "gcp:a-prod", disproved, ""); j.Asset != "root" {
		t.Fatalf("owned by %s", j.Asset)
	}
	if got.PopulationIncomplete() || got.Outcome().Status != OutcomeComplete {
		t.Fatal(got.Outcome())
	}
	// A budget that reaches only the first project: its policy, accounts,
	// bucket list, four network and database lists and two logging lists.
	e.Walk = make([]Read, RequestBudget-11)
	for i := range e.Walk {
		e.Walk[i].Sent = true
	}
	w.sent = nil
	got = CollectProjects(context.Background(), w, Target{Asset: "root", Stage: "check"}, e, sel)
	if c := got.Check; c.Cut != "limit_reached" || c.Selection.Read != 1 || c.Selection.InScope != 3 || !got.PopulationIncomplete() {
		t.Fatalf("%+v sent %v", c, w.sent)
	}
	if o := got.Outcome(); o.Reason != "limit_reached" || !strings.Contains(o.Detail, "1 of 3 projects") {
		t.Fatal(o)
	}
	js = Judge(got, "root", c)
	one(t, js, IDPublicBinding, "gcp:organizations/42", fired, "")
	one(t, js, IDPersonalAccountMember, "x@gmail.com", fired, "")
	for _, j := range js {
		if j.Verdict == disproved && j.Subject.Key == "" {
			t.Fatalf("%s disproved over a cut population", j.ID)
		}
	}
	if slices.ContainsFunc(js, func(j finding.Judgment) bool { return strings.Contains(j.Subject.Key, "a-prod") }) {
		t.Fatal("an unread project was judged")
	}
	for _, p := range got.Coverage() {
		for _, g := range p.Groups {
			if g.Selection == nil || g.Selection.Read != 1 {
				t.Fatalf("%s: %+v", g.Name, g.Selection)
			}
		}
	}
}

func TestEveryGCPRuleHasOneCoverageGroup(t *testing.T) {
	plans := projectRoot("organization").Coverage()
	for _, id := range RuleIDs() {
		n := 0
		for _, p := range plans {
			for _, g := range p.Groups {
				if slices.Contains(g.Rules, id) {
					n++
				}
				switch g.Name {
				case "Long-lived service account keys and their age", "Databases with a public address or authorized networks open to anyone", "Backups of cloud databases and declared backup buckets":
				case "Network firewall rules open to the whole internet":
					if g.Gap == nil || g.Gap.Reason != reasonHierarchical {
						t.Fatalf("%s: no hierarchical firewall gap", g.Name)
					}
				default:
					if g.Gap == nil || g.Gap.Reason != reasonInherited {
						t.Fatalf("%s: no inherited-policy gap on a project root with a parent", g.Name)
					}
				}
			}
		}
		if n != 1 {
			t.Fatalf("%s is in %d coverage groups", id, n)
		}
		if _, ok := finding.Lookup(id); !ok {
			t.Fatalf("%s has no definition", id)
		}
	}
	for _, p := range projectRoot("none").Coverage() {
		for _, g := range p.Groups {
			if g.Gap != nil && g.Gap.Reason != reasonHierarchical {
				t.Fatalf("%s: a gap on a project without a parent", g.Name)
			}
		}
	}
}

func TestTablesAndExpiry(t *testing.T) {
	for _, agent := range []string{"service-111@gcp-sa-cloudbuild.iam.gserviceaccount.com", "111@cloudservices.gserviceaccount.com", "service-org-42@gcp-sa-logging.iam.gserviceaccount.com"} {
		if !serviceAgent(agent) {
			t.Fatal(agent)
		}
	}
	for _, mine := range []string{"111-compute@developer.gserviceaccount.com", "example-prod@appspot.gserviceaccount.com", "111@cloudbuild.gserviceaccount.com", "ci@example-prod.iam.gserviceaccount.com"} {
		if serviceAgent(mine) {
			t.Fatal(mine)
		}
	}
	for role, want := range map[string]bool{"roles/owner": true, "roles/storage.admin": true, "roles/compute.instanceAdmin": true, "roles/iam.serviceAccountUser": false,
		"roles/viewer": false, "roles/iam.securityReviewer": false, "projects/p/roles/admin": false} {
		if control(role) != want {
			t.Fatal(role)
		}
	}
	b := func(expr string) IAMBinding { return IAMBinding{Role: "roles/owner", Condition: &expr} }
	for expr, want := range map[string]activity{
		`request.time < timestamp("2026-12-09T00:00:00Z")`:      activeNow,
		`request.time<timestamp("2026-12-08T10:00:00Z")`:        expired,
		`request.time < timestamp("2026-12-09")`:                uninterpreted,
		`request.time > timestamp("2020-01-01T00:00:00Z")`:      uninterpreted,
		`request.time < timestamp("2027-01-01T00:00:00Z") || x`: uninterpreted,
	} {
		if got, _ := active(b(expr), readAt); got != want {
			t.Fatalf("%s: %d", expr, got)
		}
	}
	if got, _ := active(b(`request.time < timestamp("2027-01-01T00:00:00Z")`), time.Time{}); got != unknownTime {
		t.Fatal("no collection time is not judged")
	}
}

// noSubject is the one judgment of id over the whole root.
func noSubject(t *testing.T, js []finding.Judgment, id string) finding.Judgment {
	t.Helper()
	n := 0
	var out finding.Judgment
	for _, j := range js {
		if j.ID == id && j.Subject.Key == "" {
			n++
			out = j
		}
	}
	if n != 1 {
		t.Fatalf("%s: %d judgments over the whole root, want 1", id, n)
	}
	return out
}

var peopleIDs = []string{finding.IDIdentityUnexpectedAdmin, finding.IDIdentityUnattributedAdmin, finding.IDIdentityExternalAdmin, IDPersonalAccountMember}

// A level whose policy read failed stops the people rules' disproval over
// the root even when a holder fired elsewhere: the root's judgment abstains
// with the failed read's reason and names the level.
func TestPeopleRulesAbstainOverAFailedLevel(t *testing.T) {
	c := Context{People: []Person{{Handle: "alice", Addresses: []string{"alice@example.com"}, Kind: "employee"}}}
	w := &world{policies: map[string]string{"organization": `{}`, "folders/7": `{}`,
		"a": policyOf(bind("roles/viewer", "user:bob@gmail.com"), bind("roles/owner", "user:stranger@example.com"))},
		status: map[string]int{OpProjectIAM + " b": 403}}
	js := Judge(checked(t, orgRoot("a", "b"), w, c), "root", c)
	one(t, js, IDPersonalAccountMember, "bob@gmail.com", fired, "")
	one(t, js, finding.IDIdentityUnattributedAdmin, "stranger@example.com", fired, "")
	const permission = "insufficient_permission:resourcemanager.projects.getIamPolicy"
	for _, id := range peopleIDs {
		j := noSubject(t, js, id)
		if id == finding.IDIdentityUnexpectedAdmin {
			if j.Verdict != abstained || j.Reason != reasonAdminsUndeclared {
				t.Fatalf("%s: %+v", id, j)
			}
			continue
		}
		if j.Verdict != abstained || j.Reason != permission || len(j.NotChecked) != 1 || !strings.Contains(j.NotChecked[0], "The policy of gcp:b was not read.") {
			t.Fatalf("%s: %+v", id, j)
		}
	}
	// The same root with b read whole: nobody else, so nothing over the
	// root but the declaration unexpected_admin lacks.
	w = &world{policies: map[string]string{"organization": `{}`, "folders/7": `{}`, "a": policyOf(bind("roles/viewer", "user:bob@gmail.com")), "b": `{}`}}
	js = Judge(checked(t, orgRoot("a", "b"), w, c), "root", c)
	one(t, js, IDPersonalAccountMember, "bob@gmail.com", fired, "")
	if _, ok := verdicts(js, IDPersonalAccountMember)[""]; ok {
		t.Fatal("a root judgment beside a fired holder with no gap")
	}
	for _, id := range []string{finding.IDIdentityUnattributedAdmin, finding.IDIdentityExternalAdmin} {
		one(t, js, id, "", disproved, "")
	}
	one(t, js, finding.IDIdentityUnexpectedAdmin, "", abstained, reasonAdminsUndeclared)
}

// A member of a kind scheck does not recognise (Workforce Identity
// Federation) holding Owner keeps the people rules from disproving; the
// public and service account rules judge exact member forms and still
// decide the level. The member's value is never echoed.
func TestUnrecognizedMemberStopsPeopleDisproval(t *testing.T) {
	const federated = "principal://iam.googleapis.com/locations/global/workforcePools/corp/subject/alice"
	c := Context{People: []Person{{Handle: "alice", Addresses: []string{"alice@example.com"}, Kind: "employee"}}}
	w := &world{policies: map[string]string{"example-prod": policyOf(bind("roles/owner", federated))}}
	js := Judge(checked(t, projectRoot("none"), w, c), "asset", c)
	for _, id := range peopleIDs {
		j := noSubject(t, js, id)
		if id == finding.IDIdentityUnexpectedAdmin {
			if j.Verdict != abstained || j.Reason != reasonAdminsUndeclared {
				t.Fatalf("%s: %+v", id, j)
			}
			continue
		}
		if j.Verdict != abstained || j.Reason != reasonEvidence || len(j.NotChecked) != 1 || !strings.Contains(j.NotChecked[0], "A member of a kind scheck does not recognise holds") {
			t.Fatalf("%s: %+v", id, j)
		}
	}
	one(t, js, IDPublicAdminBinding, "gcp:example-prod", disproved, "")
	one(t, js, IDSAOwner, "gcp:example-prod", disproved, "")
	for _, j := range js {
		if slices.Contains(peopleIDs, j.ID) && (strings.Contains(fmt.Sprint(j), "principal://") || strings.Contains(fmt.Sprint(j), "workforcePools")) {
			t.Fatalf("the member was echoed: %+v", j)
		}
	}
	// principalSet:// holding any role, Viewer here, stops them too.
	w = &world{policies: map[string]string{"example-prod": policyOf(bind("roles/viewer", "principalSet://iam.googleapis.com/locations/global/workforcePools/corp/*"))}}
	js = Judge(checked(t, projectRoot("none"), w, c), "asset", c)
	one(t, js, IDPersonalAccountMember, "", abstained, reasonEvidence)
	one(t, js, finding.IDIdentityUnattributedAdmin, "", abstained, reasonEvidence)
}

// A domain is the only Owner: identity.unexpected_admin still abstains over
// the root, so the group is never assessed without the declaration.
func TestUnexpectedAdminAbstainsBesideADomain(t *testing.T) {
	w := &world{policies: map[string]string{"example-prod": policyOf(bind("roles/owner", "domain:example.com"))}}
	js := Judge(checked(t, projectRoot("none"), w, Context{}), "asset", Context{})
	one(t, js, finding.IDIdentityUnattributedAdmin, "domain:example.com", fired, "")
	one(t, js, finding.IDIdentityUnexpectedAdmin, "", abstained, reasonAdminsUndeclared)
	for _, id := range []string{finding.IDIdentityUnattributedAdmin, finding.IDIdentityExternalAdmin} {
		if _, ok := verdicts(js, id)[""]; ok {
			t.Fatalf("%s: a judgment over the root with a holder and no gap", id)
		}
	}
}

// A project an exclude entry dropped was not read: no disproval over the
// root (docs/spec/gcp-collector.md, "Shared rules"), what was read still
// fires.
func TestExcludedProjectsBlockRootDisproval(t *testing.T) {
	c := Context{People: []Person{{Handle: "alice", Addresses: []string{"alice@example.com"}, Kind: "employee"}}}
	world := func() *world {
		return &world{policies: map[string]string{"organization": `{}`, "folders/7": `{}`, "a": `{}`}}
	}
	e := orgRoot("a")
	js := Judge(checked(t, e, world(), c), "root", c)
	for _, id := range []string{finding.IDIdentityUnattributedAdmin, finding.IDIdentityExternalAdmin, IDPersonalAccountMember} {
		one(t, js, id, "", disproved, "")
	}
	e.Excluded = 1
	js = Judge(checked(t, e, world(), c), "root", c)
	one(t, js, finding.IDIdentityUnexpectedAdmin, "", abstained, reasonAdminsUndeclared)
	for _, id := range peopleIDs[1:] {
		j := noSubject(t, js, id)
		if j.Verdict != abstained || j.Reason != reasonInventory || !strings.Contains(j.NotChecked[0], "1 project excluded by your exclude entries was not read.") {
			t.Fatalf("%s: %+v", id, j)
		}
	}
	w := world()
	w.policies["a"] = policyOf(bind("roles/viewer", "user:bob@gmail.com"))
	js = Judge(checked(t, e, w, c), "root", c)
	one(t, js, IDPersonalAccountMember, "bob@gmail.com", fired, "")
	one(t, js, IDPersonalAccountMember, "", abstained, reasonInventory)
}

// What a coverage line says was checked counts only answered reads.
func TestLevelsReadCountsAnsweredReads(t *testing.T) {
	w := &world{policies: map[string]string{"organization": `{}`, "a": `{}`, "b": `{}`}, status: map[string]int{OpFolderIAM + " 7": 403, OpProjectIAM + " b": 403}}
	if got := checked(t, orgRoot("a", "b"), w, Context{}).levelsRead(); got != "the organization and 1 project" {
		t.Fatal(got)
	}
	w = &world{status: map[string]int{OpOrganizationIAM: 403, OpFolderIAM + " 7": 403, OpProjectIAM + " a": 403}}
	if got := checked(t, orgRoot("a"), w, Context{}).levelsRead(); !strings.HasPrefix(got, "no project, folder or organization") {
		t.Fatal(got)
	}
	w = &world{status: map[string]int{OpProjectIAM + " example-prod": 403}}
	if got := checked(t, projectRoot("none"), w, Context{}).levelsRead(); !strings.HasPrefix(got, "no project") {
		t.Fatal(got)
	}
}

// Each family's "Checked:" counts only the projects whose own list was
// answered: Cloud SQL off everywhere never reads as Cloud SQL checked, and
// an empty Cloud SQL population read whole says so.
func TestCoverageCountsEachFamilysOwnReads(t *testing.T) {
	groups := func(e Evidence) map[string]finding.CoverageGroup {
		out := map[string]finding.CoverageGroup{}
		for _, p := range e.Coverage() {
			for _, g := range p.Groups {
				out[g.Name] = g
			}
		}
		return out
	}
	off := &world{status: map[string]int{OpSQLInstances + " a": 403, OpSQLInstances + " b": 403},
		reasons: map[string]string{OpSQLInstances + " a": "unavailable:api_disabled", OpSQLInstances + " b": "unavailable:api_disabled"}}
	g := groups(checked(t, orgRoot("a", "b"), off, Context{}))
	fw, db, bk := g["Network firewall rules open to the whole internet"], g["Databases with a public address or authorized networks open to anyone"], g["Backups of cloud databases and declared backup buckets"]
	if !strings.HasPrefix(fw.Limit, "Checked: the VPC firewall rules in 2 projects ") {
		t.Fatal(fw.Limit)
	}
	for _, sg := range []finding.CoverageGroup{db, bk} {
		if !strings.HasPrefix(sg.Limit, "Checked: nothing, since no Cloud SQL instance list was answered.") || sg.Absent != "" {
			t.Fatalf("%s: %q %q", sg.Name, sg.Limit, sg.Absent)
		}
	}
	g = groups(checked(t, projectRoot("none"), &world{}, Context{}))
	if db := g["Databases with a public address or authorized networks open to anyone"]; db.Absent != "Google listed no Cloud SQL instance in the project example-prod." ||
		!strings.Contains(db.Limit, "in the project example-prod") {
		t.Fatalf("%+v", db)
	}
}
