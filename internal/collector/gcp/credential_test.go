package gcp

import (
	"context"
	"strings"
	"testing"

	"github.com/b87/scheck/internal/engagement/gate"
	"github.com/b87/scheck/internal/finding"
	"github.com/b87/scheck/internal/policy"
)

func credentialAnswer(status int, body string) gate.Result {
	return gate.Result{Decision: "sent", Sent: true, RequestID: "c1", Response: &gate.Response{Status: status, Body: []byte(body)}}
}

func TestCredentialReadIsStrict(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		status     int
		redacted   bool
		outcome    string
		held       string
	}{
		{"none held: Google leaves the list out", `{}`, 200, false, CredentialNoneObserved, ""},
		{"an empty list", `{"permissions":[]}`, 200, false, CredentialNoneObserved, ""},
		{"held, in the list's order", `{"permissions":["logging.sinks.update","storage.objects.get"]}`, 200, false, CredentialBeyondReads, "storage.objects.get,logging.sinks.update"},
		{"null", `{"permissions":null}`, 200, false, CredentialUnknown, ""},
		{"not an array", `{"permissions":"storage.objects.get"}`, 200, false, CredentialUnknown, ""},
		{"a name not asked", `{"permissions":["storage.objects.get","owner.everything"]}`, 200, false, CredentialUnknown, ""},
		{"not an object", `[]`, 200, false, CredentialUnknown, ""},
		{"refused", ``, 403, false, CredentialUnknown, ""},
		{"redacted", `{"permissions":["storage.objects.get"]}`, 200, true, CredentialUnknown, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := credentialAnswer(tc.status, tc.body)
			if tc.redacted {
				res.Response.Redactions = []policy.Hit{{Rule: "operator", Bytes: 3}}
			}
			cr := credentialRead("p", readOf(OpCredentialTest, "", res), res)
			if cr.Outcome != tc.outcome || strings.Join(cr.Held, ",") != tc.held {
				t.Fatalf("%s %v", cr.Outcome, cr.Held)
			}
		})
	}
}

func TestCheckCredentialFollowsPlanAndCombinesWorst(t *testing.T) {
	answers := map[string]gate.Result{
		"a": credentialAnswer(200, `{}`),
		"b": credentialAnswer(200, `{"permissions":["storage.objects.get","compute.firewalls.update"]}`),
		"c": credentialAnswer(403, ``),
	}
	var sent []string
	g := senderFunc(func(r gate.Request) gate.Result {
		if r.Op != OpCredentialTest || r.Stage != "recon" {
			t.Fatalf("%+v", r)
		}
		sent = append(sent, r.Params["project"])
		return answers[r.Params["project"]]
	})
	e := orgRoot("a", "b", "c")
	sel := ProjectSelection{Order: []SelectedProject{{ID: "a"}, {ID: "b"}, {ID: "c"}}}
	got := CheckCredential(context.Background(), g, Target{Asset: orgAsset, Stage: "recon"}, e, sel)
	if strings.Join(sent, ",") != "a,b,c" || got.Credential.Outcome() != CredentialBeyondReads {
		t.Fatalf("%v %s", sent, got.Credential.Outcome())
	}
	if len(got.Reads()) != len(e.Reads())+3 {
		t.Fatal("the credential reads are not counted against the budget")
	}
	n := CredentialNote(got, orgAsset)
	if n.Kind != "gcp_credential_warning" {
		t.Fatal(n)
	}
	for _, want := range []string{"b: storage.objects.get, compute.firewalls.update", "scheck sent only its declared reads.",
		"Permissions beyond the 14 on scheck's list (" + gate.CredentialPermissionsVersion + ") were not tested.",
		"In b this credential can read the data in buckets or secrets; scheck did not.", "Security Reviewer and Browser", "delete any key made for this assessment"} {
		if !strings.Contains(n.Detail, want) {
			t.Fatalf("no %q in %s", want, n.Detail)
		}
	}
	// Without b, the refused project makes the whole unknown.
	sel.Order = []SelectedProject{{ID: "a"}, {ID: "c"}}
	n = CredentialNote(CheckCredential(context.Background(), g, Target{Asset: orgAsset, Stage: "recon"}, e, sel), orgAsset)
	if n.Kind != "gcp_credential" || !strings.Contains(n.Detail, "was not determined (c: ") || strings.Contains(strings.ToLower(n.Detail), "read-only") {
		t.Fatal(n.Detail)
	}
	// Only a: none observed, never "read-only".
	sel.Order = []SelectedProject{{ID: "a"}}
	n = CredentialNote(CheckCredential(context.Background(), g, Target{Asset: orgAsset, Stage: "recon"}, e, sel), orgAsset)
	if n.Kind != "gcp_credential" || !strings.Contains(n.Detail, "came back on a.") || !strings.Contains(n.Detail, "does not show that it can change nothing") ||
		strings.Contains(strings.ToLower(n.Detail), "read-only") {
		t.Fatal(n.Detail)
	}
}

func TestCheckCredentialCapsAndUnbound(t *testing.T) {
	var sent int
	g := senderFunc(func(gate.Request) gate.Result { sent++; return credentialAnswer(200, `{}`) })
	// Unbound: nothing sent, unknown.
	got := CheckCredential(context.Background(), g, Target{Asset: orgAsset, Stage: "recon"}, Evidence{}, ProjectSelection{Order: []SelectedProject{{ID: "a"}}})
	if sent != 0 || got.Credential.Outcome() != CredentialUnknown || CredentialNote(got, orgAsset).Kind != "gcp_credential" {
		t.Fatal(sent, got.Credential)
	}
	// Past the cap, a project is not tested and the outcome is unknown.
	sel := ProjectSelection{}
	for i := range credentialProjects + 2 {
		sel.Order = append(sel.Order, SelectedProject{ID: "p" + strings.Repeat("x", i%3) + string(rune('a'+i%26))})
	}
	got = CheckCredential(context.Background(), g, Target{Asset: orgAsset, Stage: "recon"}, orgRoot(), sel)
	if sent != credentialProjects || len(got.Credential.NotTested) != 2 || got.Credential.Outcome() != CredentialUnknown {
		t.Fatalf("sent %d, not tested %d, %s", sent, len(got.Credential.NotTested), got.Credential.Outcome())
	}
	// A project root names no project: the gate binds it.
	sent = 0
	p := senderFunc(func(r gate.Request) gate.Result {
		if len(r.Params) != 0 {
			t.Fatalf("%+v", r.Params)
		}
		sent++
		return credentialAnswer(200, `{}`)
	})
	got = CheckCredential(context.Background(), p, Target{Asset: "cloud:gcp:example-prod", Stage: "recon"}, projectRoot("none"), Select(projectRoot("none"), "cloud:gcp:example-prod", Context{}))
	if sent != 1 || got.Credential.Outcome() != CredentialNoneObserved {
		t.Fatal(sent, got.Credential)
	}
}

func TestQuotaNote(t *testing.T) {
	if _, ok := QuotaNote(projectRoot("none"), "cloud:gcp:example-prod", "example-prod"); ok {
		t.Fatal("a project root's quota project needs no note")
	}
	if n, ok := QuotaNote(orgRoot("a-prod"), orgAsset, "a-prod"); !ok || !strings.Contains(n.Detail, "from the moment the organization's walk returned it, the walk's later pages included") {
		t.Fatal(n)
	}
	if n, ok := QuotaNote(orgRoot("a-prod"), orgAsset, "z-billing"); !ok || !strings.Contains(n.Detail, "no read was charged to it") {
		t.Fatal(n)
	}
}

// access.admins by cloud root: a project's own entry decides its roles,
// the organization's the rest; a level with no entry abstains.
func TestUnexpectedAdminByCloudRoot(t *testing.T) {
	people := []Person{{Handle: "alice", Addresses: []string{"alice@example.com"}}, {Handle: "bob", Addresses: []string{"bob@gmail.com"}}}
	e := orgRoot("a-prod", "b-dev")
	w := &world{policies: map[string]string{
		"organization": `{}`, "folders/7": `{}`,
		"a-prod": policyOf(bind("roles/owner", "user:alice@example.com", "user:bob@gmail.com")),
		"b-dev":  policyOf(bind("roles/editor", "user:bob@gmail.com")),
	}}
	run := func(c Context) []judged {
		w.sent = nil
		got := CollectProjects(context.Background(), w, Target{Asset: orgAsset, Stage: "check"}, e, Select(e, orgAsset, c))
		return []judged{{js: Judge(got, orgAsset, c), notes: Notes(got, orgAsset, c)}}
	}
	// Only the organization's entry, listing alice: bob fires, alice is
	// disproved.
	c := Context{People: people, AdminsDeclared: true, ExpectedAdmins: []string{"alice"}}
	r := run(c)[0]
	one(t, r.js, "identity.unexpected_admin", "alice@example.com", disproved, "")
	if j := one(t, r.js, "identity.unexpected_admin", "bob@gmail.com", fired, ""); !strings.Contains(j.Excerpt, "access.admins for gcp:organizations/42 does not list bob") {
		t.Fatal(j.Excerpt)
	}
	// b-dev's own entry lists bob: bob still fires for a-prod.
	c.ProjectAdmins = map[string][]string{"b-dev": {"bob"}}
	r = run(c)[0]
	if j := one(t, r.js, "identity.unexpected_admin", "bob@gmail.com", fired, ""); !strings.HasSuffix(j.Excerpt, "access.admins for gcp:organizations/42 does not list bob.") {
		t.Fatal(j.Excerpt)
	}
	// Each project with its own entry listing whoever holds it: disproved.
	c.ProjectAdmins["a-prod"] = []string{"alice", "bob"}
	r = run(c)[0]
	one(t, r.js, "identity.unexpected_admin", "bob@gmail.com", disproved, "")
	// No organization entry, only b-dev's: a-prod's grants are undeclared.
	c = Context{People: people, ProjectAdmins: map[string][]string{"b-dev": {"bob"}}}
	r = run(c)[0]
	one(t, r.js, "identity.unexpected_admin", "alice@example.com", abstained, reasonAdminsUndeclared)
	// Nothing declared at all: the root's abstention and the readout line.
	r = run(Context{People: people})[0]
	one(t, r.js, "identity.unexpected_admin", "bob@gmail.com", abstained, reasonAdminsUndeclared)
	if !strings.Contains(noteText(r.notes), "access.admins has no entry for gcp:organizations/42") {
		t.Fatal(noteText(r.notes))
	}
	// A listed administrator who holds neither role: a readout line.
	r = run(Context{People: append(people, Person{Handle: "dana", Addresses: []string{"dana@example.com"}}), AdminsDeclared: true, ExpectedAdmins: []string{"alice", "dana"}})[0]
	if !strings.Contains(noteText(r.notes), "Declared expected administrator dana (access.admins for gcp:organizations/42) was not observed") {
		t.Fatal(noteText(r.notes))
	}
}

// A grant the rule cannot settle (a condition) at a level whose entry does
// not list the person keeps the rule from disproving, though another grant
// is active where they are listed; a whole domain holding a role leaves
// the root's judgment undecided even with access.admins declared.
func TestUnexpectedAdminDoesNotDisproveOverAnUnsettledGrant(t *testing.T) {
	people := []Person{{Handle: "alice", Addresses: []string{"alice@example.com"}}}
	e := orgRoot("a-prod", "b-dev")
	w := &world{policies: map[string]string{
		"organization": `{}`, "folders/7": `{}`,
		"a-prod": policyOf(bind("roles/owner", "user:alice@example.com")),
		"b-dev":  policyOf(conditional("roles/editor", `request.time < timestamp("2099-01-01T00:00:00Z") && x`, "user:alice@example.com")),
	}}
	c := Context{People: people, AdminsDeclared: true, ExpectedAdmins: []string{"alice"}, ProjectAdmins: map[string][]string{"b-dev": {"bob"}}}
	got := CollectProjects(context.Background(), w, Target{Asset: orgAsset, Stage: "check"}, e, Select(e, orgAsset, c))
	one(t, Judge(got, orgAsset, c), "identity.unexpected_admin", "alice@example.com", abstained, reasonCondition)

	w = &world{policies: map[string]string{"example-prod": policyOf(bind("roles/owner", "domain:example.com"))}}
	c = Context{AdminsDeclared: true, ExpectedAdmins: []string{"alice"}, People: people}
	js := Judge(checked(t, projectRoot("none"), w, c), "asset", c)
	if j := one(t, js, "identity.unexpected_admin", "", abstained, reasonPeopleUndeclared); !strings.Contains(strings.Join(j.NotChecked, " "), "Every account in example.com holds Owner or Editor") {
		t.Fatal(j.NotChecked)
	}

	// A listed user beside the domain: the user is disproved, and the
	// root's abstention still stands, so the rule is not complete.
	w = &world{policies: map[string]string{"example-prod": policyOf(bind("roles/owner", "user:alice@example.com", "domain:example.com"))}}
	got = checked(t, projectRoot("none"), w, c)
	js = Judge(got, "asset", c)
	one(t, js, "identity.unexpected_admin", "alice@example.com", disproved, "")
	if j := one(t, js, "identity.unexpected_admin", "", abstained, reasonPeopleUndeclared); !strings.Contains(strings.Join(j.NotChecked, " "), "Every account in example.com holds Owner or Editor") {
		t.Fatal(j.NotChecked)
	}
	// A group beside the listed user abstains on its own subject.
	w = &world{policies: map[string]string{"example-prod": policyOf(bind("roles/owner", "user:alice@example.com", "group:ops@example.com"))}}
	js = Judge(checked(t, projectRoot("none"), w, c), "asset", c)
	one(t, js, "identity.unexpected_admin", "alice@example.com", disproved, "")
	one(t, js, "identity.unexpected_admin", "group:ops@example.com", abstained, reasonGroup)
	// Neither line claims a declared administrator holds no role while a
	// group or a domain, whose members are not read, holds one.
	c.ExpectedAdmins = []string{"alice", "dana"}
	c.People = append(c.People, Person{Handle: "dana", Addresses: []string{"dana@example.com"}})
	for _, member := range []string{"group:ops@example.com", "domain:example.com"} {
		w = &world{policies: map[string]string{"example-prod": policyOf(bind("roles/owner", "user:alice@example.com", member))}}
		if n := noteText(Notes(checked(t, projectRoot("none"), w, c), "asset", c)); strings.Contains(n, "Declared expected administrator dana") {
			t.Fatalf("%s: %s", member, n)
		}
	}
}

// A level whose own access.admins entry does not list the person, and
// whose policy was not read, keeps their disproval from standing: they
// could hold Owner there unseen.
func TestUnexpectedAdminAbstainsOverAnUnreadLevelThatDoesNotListThem(t *testing.T) {
	people := []Person{{Handle: "alice", Addresses: []string{"alice@example.com"}}, {Handle: "bob", Addresses: []string{"bob@example.com"}}}
	e := orgRoot("a-prod", "b-dev")
	w := &world{policies: map[string]string{"organization": `{}`, "folders/7": `{}`, "a-prod": policyOf(bind("roles/owner", "user:alice@example.com"))},
		status: map[string]int{OpProjectIAM + " b-dev": 403}}
	c := Context{People: people, AdminsDeclared: true, ExpectedAdmins: []string{"alice"}, ProjectAdmins: map[string][]string{"b-dev": {"bob"}}}
	got := CollectProjects(context.Background(), w, Target{Asset: orgAsset, Stage: "check"}, e, Select(e, orgAsset, c))
	j := one(t, Judge(got, orgAsset, c), "identity.unexpected_admin", "alice@example.com", abstained, "insufficient_permission:resourcemanager.projects.getIamPolicy")
	if !strings.Contains(strings.Join(j.NotChecked, " "), "The policy of gcp:b-dev was not read. access.admins does not list alice there") {
		t.Fatal(j.NotChecked)
	}
	// b-dev's entry lists her too: the unread level could not hold an
	// unlisted grant, so she is disproved.
	c.ProjectAdmins["b-dev"] = []string{"alice", "bob"}
	got = CollectProjects(context.Background(), w, Target{Asset: orgAsset, Stage: "check"}, e, Select(e, orgAsset, c))
	one(t, Judge(got, orgAsset, c), "identity.unexpected_admin", "alice@example.com", disproved, "")
	// A project the budget never reached, decided by the root's entry,
	// which does not list her: the same.
	c = Context{People: people, AdminsDeclared: true, ExpectedAdmins: []string{"bob"}, ProjectAdmins: map[string][]string{"a-prod": {"alice"}}}
	got = CollectProjects(context.Background(), w, Target{Asset: orgAsset, Stage: "check"}, e, Select(e, orgAsset, c))
	got.Check.Projects = got.Check.Projects[:1]
	got.Check.Selection.Read = 1
	one(t, Judge(got, orgAsset, c), "identity.unexpected_admin", "alice@example.com", abstained, "unavailable:gcp_evidence")
}

type judged struct {
	js    []finding.Judgment
	notes []Note
}

func noteText(ns []Note) string {
	var out []string
	for _, n := range ns {
		out = append(out, n.Detail)
	}
	return strings.Join(out, "\n")
}
