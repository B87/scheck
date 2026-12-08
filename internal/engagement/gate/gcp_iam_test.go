package gate

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
)

// Step 2's reads (docs/spec/gcp-collector.md, "Boundary", "Admission of
// parameters", "Verification"): the reviewed getIamPolicy POST with its
// literal body, a project's service accounts, and key lists admitted only
// for an account that project's current list returned.

const gcpPolicySecret = "ghp_" + "policyseed0123456789abcdefghijklmnopq"

func gcpPolicyBody() string {
	return `{"version":3,"etag":"BwXyz","bindings":[` +
		`{"role":"roles/owner","members":["user:alice@example.com"]},` +
		`{"role":"roles/viewer","members":["allUsers"],"condition":{"title":"` + gcpCanary + `","expression":"request.time < timestamp(\"2030-01-01T00:00:00Z\") || '` + gcpPolicySecret + `' == ''"}}]}`
}

func TestGCPPolicyReadPostsTheLiteralBody(t *testing.T) {
	w, f := newGCPWorld(t, gcpProjectAsset)
	wsAuthorized(t, w)
	f.reply = func(r *http.Request) (int, string) {
		if strings.HasSuffix(r.URL.Path, ":getIamPolicy") {
			return 200, gcpPolicyBody()
		}
		return 200, gcpProjectBody("example-prod", "111", "")
	}
	g := w.gate()
	if res := gcpSend(g, "gcp.root_project", gcpProjectAsset, nil); !res.OK() {
		t.Fatalf("bind: %+v", res)
	}
	res := gcpSend(g, "gcp.project_iam", gcpProjectAsset, nil)
	if !res.OK() || res.Response.Status != 200 {
		t.Fatalf("%+v", res)
	}
	if posts := f.postsSent(); len(posts) != 1 || posts[0] != `/v3/projects/example-prod:getIamPolicy {"options":{"requestedPolicyVersion":3}}` {
		t.Fatalf("posts %q", posts)
	}
	var doc map[string]any
	if err := json.Unmarshal(res.Response.Body, &doc); err != nil {
		t.Fatal(err)
	}
	// Only the kept fields: no etag, version or condition title.
	if _, has := doc["etag"]; has || doc["version"] != nil || strings.Contains(string(res.Response.Body), gcpCanary) {
		t.Fatalf("kept beyond the projection: %s", res.Response.Body)
	}
	if !strings.Contains(string(res.Response.Body), "allUsers") || !strings.Contains(string(res.Response.Body), "[REDACTED:") {
		t.Fatalf("body %s", res.Response.Body)
	}
	audit := w.audit.String()
	for _, secret := range []string{gcpPolicySecret, gcpCanary} {
		if strings.Contains(audit, secret) || strings.Contains(gcpSeen(res), secret) {
			t.Fatalf("leaked %.20q", secret)
		}
	}
}

// A caller cannot name a project root's project, nor send any POST but
// the registry's: the op is the only place a body comes from.
func TestGCPPolicyReadTakesNoCallerProject(t *testing.T) {
	w, f := newGCPWorld(t, gcpProjectAsset)
	wsAuthorized(t, w)
	f.reply = func(*http.Request) (int, string) { return 200, gcpProjectBody("example-prod", "111", "") }
	g := w.gate()
	gcpSend(g, "gcp.root_project", gcpProjectAsset, nil)
	if res := gcpSend(g, "gcp.project_iam", gcpProjectAsset, map[string]string{"project": "example-prod"}); res.Decision != "refused:tenant_binding" {
		t.Fatalf("%+v", res)
	}
	if len(f.postsSent()) != 0 {
		t.Fatal("a refused policy read was sent")
	}
}

func TestGCPPostRegistryInvariants(t *testing.T) {
	if err := checkPostClasses(); err != nil {
		t.Fatal(err)
	}
	pc := postClasses[GetIAMPolicy]
	if pc.body != `{"options":{"requestedPolicyVersion":3}}` || pc.auth != GCPADC || !strings.Contains(pc.doc, "getIamPolicy") {
		t.Fatalf("%+v", pc)
	}
	// Exactly the two reviewed classes (docs/spec/gcp-collector.md,
	// "Boundary").
	if len(postClasses) != 2 || postClasses[TestIAMPermissions].body == "" {
		t.Fatal("the read-only POST classes are not exactly getIamPolicy and testIamPermissions")
	}
	saved := postClasses[GetIAMPolicy]
	defer func() { postClasses[GetIAMPolicy] = saved }()
	for _, bad := range []postClass{
		{body: `{"options":{"requestedPolicyVersion":{version}}}`, urls: saved.urls, auth: GCPADC, doc: saved.doc},
		{body: `not json`, urls: saved.urls, auth: GCPADC, doc: saved.doc},
		{body: saved.body, urls: saved.urls, auth: GCPADC},
		{body: saved.body, auth: GCPADC, doc: saved.doc},
	} {
		postClasses[GetIAMPolicy] = bad
		if _, err := NewRegistry(gcpIAMTestOps()...); err == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
}

func TestGCPIAMOpInvariants(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(ops []Op) []Op
		want string
	}{
		{"a POST with no class", func(ops []Op) []Op { ops[0].Post = ""; return ops }, "POST is allowed only"},
		{"an unknown class", func(ops []Op) []Op { ops[0].Post = "setIamPolicy"; return ops }, "POST is allowed only"},
		{"the class elsewhere", func(ops []Op) []Op {
			ops[0].URL = "https://cloudresourcemanager.googleapis.com/v3/projects/{project}:setIamPolicy"
			return ops
		}, "compiled URLs"},
		{"the class on a GET", func(ops []Op) []Op { ops[3].Post = GetIAMPolicy; return ops }, "only a POST names"},
		{"a policy read keeping nothing", func(ops []Op) []Op { ops[0].Keep = nil; return ops }, "declares no fields it keeps"},
		{"a folder elsewhere", func(ops []Op) []Op {
			ops[2].Params = append(ops[2].Params, Param{Name: "folder", Type: GCPFolder})
			ops[2].URL = gcpOrganizationIAMURL
			return ops
		}, "not used"},
		{"a service account on the account list", func(ops []Op) []Op {
			ops[3].Params = append(ops[3].Params, Param{Name: "service_account", Type: GCPServiceAccount})
			return ops
		}, "not used"},
		{"another key query", func(ops []Op) []Op {
			ops[4].URL = "https://iam.googleapis.com/v1/projects/{project}/serviceAccounts/{service_account}/keys?keyTypes=SYSTEM_MANAGED"
			return ops
		}, "names a service account"},
		{"keys paged", func(ops []Op) []Op {
			ops[4].List.Next, ops[4].List.MaxPages = &Pages{Param: "page_token", Field: "nextPageToken"}, 10
			return ops
		}, "one page of keys"},
		{"the account list without its email", func(ops []Op) []Op { ops[3].Keep = []string{"disabled"}; return ops }, "kept with its email"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewRegistry(append(gcpTestOps(), tc.edit(gcpIAMTestOps())...)...)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

func gcpAccountsReply(project string, emails ...string) string {
	var items []string
	for _, e := range emails {
		items = append(items, `{"name":"projects/`+project+`/serviceAccounts/`+e+`","email":"`+e+`","displayName":"`+gcpCanary+`","oauth2ClientId":"9"}`)
	}
	return `{"accounts":[` + strings.Join(items, ",") + `]}`
}

func TestGCPKeyListAdmitsOnlyTheProjectsCurrentAccounts(t *testing.T) {
	w, f := newGCPWorld(t, gcpProjectAsset)
	wsAuthorized(t, w)
	deploy := "deploy@example-prod.iam.gserviceaccount.com"
	listed := []string{deploy, "111-compute@developer.gserviceaccount.com"}
	f.reply = func(r *http.Request) (int, string) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/serviceAccounts"):
			return 200, gcpAccountsReply("example-prod", listed...)
		case strings.HasSuffix(r.URL.Path, "/keys"):
			return 200, `{"keys":[{"name":"projects/example-prod/serviceAccounts/` + deploy + `/keys/abc","keyType":"USER_MANAGED","privateKeyData":"` + gcpPolicySecret + `"}]}`
		}
		return 200, gcpProjectBody("example-prod", "111", "")
	}
	g := w.gate()
	keys := func(email string) Result {
		return gcpSend(g, "gcp.service_account_keys", gcpProjectAsset, map[string]string{"service_account": email})
	}
	gcpSend(g, "gcp.root_project", gcpProjectAsset, nil)
	// Before any list read, no account is admitted.
	if res := keys(deploy); res.Decision != "refused:tenant_binding" {
		t.Fatalf("%+v", res)
	}
	if res := gcpSend(g, "gcp.service_accounts", gcpProjectAsset, nil); !res.OK() || strings.Contains(string(res.Response.Body), gcpCanary) {
		t.Fatalf("%+v", res)
	}
	res := keys(deploy)
	if !res.OK() || strings.Contains(gcpSeen(res), gcpPolicySecret) || strings.Contains(w.audit.String(), gcpPolicySecret) {
		t.Fatalf("%+v", res)
	}
	if !strings.Contains(string(res.Response.Body), `"keyType":"USER_MANAGED"`) {
		t.Fatalf("%s", res.Response.Body)
	}
	// Another project's account, or one the list did not return, is never
	// sent.
	for _, email := range []string{"other@another-project.iam.gserviceaccount.com", "not-an-email"} {
		if res := keys(email); res.OK() {
			t.Fatalf("%s admitted: %+v", email, res)
		}
	}
	// A new read of the list is the current one: an account it no longer
	// returns is not admitted.
	listed = listed[1:]
	gcpSend(g, "gcp.service_accounts", gcpProjectAsset, nil)
	if res := keys(deploy); res.Decision != "refused:tenant_binding" {
		t.Fatalf("%+v", res)
	}
	for _, p := range f.apiPaths() {
		if strings.Contains(p, "another-project") || strings.Contains(p, "not-an-email") {
			t.Fatalf("sent %s", p)
		}
	}
	if n := len(slices.DeleteFunc(f.apiPaths(), func(p string) bool { return !strings.HasSuffix(p, "/keys?keyTypes=USER_MANAGED") })); n != 1 {
		t.Fatalf("%d key reads", n)
	}
}

// Under an organization: the organization's and the walk's folders'
// policies are read, a folder the walk did not return is refused, and an
// excluded project's policy, accounts and keys are never contacted.
func TestGCPOrganizationPoliciesAndExclusion(t *testing.T) {
	w, f := newGCPWorld(t, gcpOrgAsset)
	w.scope.excluded = map[string]string{"cloud:gcp:example-secret": "exclude[0]"}
	wsAuthorized(t, w)
	f.reply = func(r *http.Request) (int, string) {
		switch {
		case strings.HasSuffix(r.URL.Path, ":getIamPolicy"):
			return 200, `{"bindings":[{"role":"roles/viewer","members":["group:eng@example.com"]}]}`
		case strings.HasSuffix(r.URL.Path, "/serviceAccounts"):
			return 200, gcpAccountsReply("example-prod", "deploy@example-prod.iam.gserviceaccount.com")
		}
		return gcpOrgReply(r)
	}
	g := w.gate()
	if res := gcpSend(g, "gcp.root_organization", gcpOrgAsset, nil); !res.OK() {
		t.Fatalf("%+v", res)
	}
	gcpWalk(t, g, "gcp.projects", "organizations/123456789012")
	gcpWalk(t, g, "gcp.folders", "organizations/123456789012")
	gcpWalk(t, g, "gcp.projects", "folders/77")
	gcpWalk(t, g, "gcp.folders", "folders/77")
	if res := gcpSend(g, "gcp.organization_iam", gcpOrgAsset, nil); !res.OK() {
		t.Fatalf("org policy: %+v", res)
	}
	if res := gcpSend(g, "gcp.organization_iam", gcpOrgAsset, map[string]string{"organization": "123456789012"}); res.Decision != "refused:tenant_binding" {
		t.Fatalf("%+v", res)
	}
	if res := gcpSend(g, "gcp.folder_iam", gcpOrgAsset, map[string]string{"folder": "77"}); !res.OK() {
		t.Fatalf("folder policy: %+v", res)
	}
	if res := gcpSend(g, "gcp.folder_iam", gcpOrgAsset, map[string]string{"folder": "99"}); res.Decision != "refused:tenant_binding" {
		t.Fatalf("%+v", res)
	}
	if res := gcpSend(g, "gcp.project_iam", gcpOrgAsset, map[string]string{"project": "example-prod"}); !res.OK() {
		t.Fatalf("project policy: %+v", res)
	}
	for _, op := range []string{"gcp.project_iam", "gcp.service_accounts"} {
		if res := gcpSend(g, op, gcpOrgAsset, map[string]string{"project": "example-secret"}); res.OK() {
			t.Fatalf("%s on the excluded project: %+v", op, res)
		}
	}
	if res := gcpSend(g, "gcp.service_account_keys", gcpOrgAsset, map[string]string{"project": "example-secret", "service_account": "deploy@example-secret.iam.gserviceaccount.com"}); res.OK() {
		t.Fatalf("%+v", res)
	}
	// The account list of one project admits nothing for another.
	gcpSend(g, "gcp.service_accounts", gcpOrgAsset, map[string]string{"project": "example-prod"})
	if res := gcpSend(g, "gcp.service_account_keys", gcpOrgAsset, map[string]string{"project": "example-dev", "service_account": "deploy@example-prod.iam.gserviceaccount.com"}); res.Decision != "refused:tenant_binding" {
		t.Fatalf("%+v", res)
	}
	for _, p := range f.apiPaths() {
		if strings.Contains(p, "example-secret") || strings.Contains(p, "folders/99") {
			t.Fatalf("contacted %s", p)
		}
	}
	posts := f.postsSent()
	if len(posts) != 3 || !slices.Contains(posts, `/v3/folders/77:getIamPolicy {"options":{"requestedPolicyVersion":3}}`) ||
		!slices.Contains(posts, `/v3/organizations/123456789012:getIamPolicy {"options":{"requestedPolicyVersion":3}}`) {
		t.Fatalf("posts %q", posts)
	}
}
