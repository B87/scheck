package gate

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// The GCP binding (docs/spec/gcp-collector.md, "Credentials", "Roots and
// binding", "Errors", "Verification"), against fake Google servers.

const (
	gcpProjectAsset = "cloud:gcp:example-prod"
	gcpOrgAsset     = "cloud:gcp:organizations/123456789012"
	gcpCanary       = "CANARY-gcp-labels-0123456789"
)

// gcpTestOps are the collector's step 1 ops, declared here as the gate's
// tests cannot import the collector, and one per-project read standing in
// for the reads later steps add.
func gcpTestOps() []Op {
	base := func(id, u, subject string, params []Param, keep []string) Op {
		return Op{ID: id, Provider: "gcp", Method: GET, URL: u, Subject: subject, Params: params, Level: Observe, Auth: GCPADC,
			Accept: []string{"application/json"}, Keep: keep, MaxBytes: 1 << 20}
	}
	project := []Param{{Name: "project", Type: GCPProject}}
	org := []Param{{Name: "organization", Type: GCPOrganization}}
	walk := append(slices.Clone(org), Param{Name: "parent", Type: GCPParent}, Param{Name: "page_token", Type: Cursor, Optional: true})
	projects := base("gcp.projects", "https://cloudresourcemanager.googleapis.com/v3/projects?parent={parent}&pageToken={page_token}", "cloud:gcp:organizations/{organization}", walk, []string{"name", "projectId", "parent", "state"})
	projects.List = &List{Items: "projects", Kind: KindProject, ExcludeKey: "projectId", Subject: "cloud:gcp:{key}", Next: &Pages{Param: "page_token", Field: "nextPageToken"}, MaxPages: 10}
	folders := base("gcp.folders", "https://cloudresourcemanager.googleapis.com/v3/folders?parent={parent}&pageToken={page_token}", "cloud:gcp:organizations/{organization}", walk, []string{"name", "parent", "state"})
	folders.List = &List{Items: "folders", Kind: KindOther, Next: &Pages{Param: "page_token", Field: "nextPageToken"}, MaxPages: 10}
	return []Op{
		base("gcp.root_project", gcpProjectURL, "cloud:gcp:{project}", project, []string{"name", "projectId", "parent", "state"}),
		base("gcp.root_organization", gcpOrganizationURL, "cloud:gcp:organizations/{organization}", org, []string{"name", "state"}),
		projects, folders,
		base("gcp.test_detail", "https://cloudresourcemanager.googleapis.com/v3/projects/{project}/detail", "cloud:gcp:{project}", project, []string{"name"}),
	}
}

// gcpIAMTestOps are step 2's reads: the policy reads of the reviewed POST
// class at each level, a project's service accounts and one account's
// user-managed keys, as the collector declares them.
func gcpIAMTestOps() []Op {
	base := func(id, u, subject string, params []Param, keep []string) Op {
		return Op{ID: id, Provider: "gcp", Method: GET, URL: u, Subject: subject, Params: params, Level: Observe, Auth: GCPADC,
			Accept: []string{"application/json"}, Keep: keep, MaxBytes: 1 << 20}
	}
	policy := []string{"bindings.role", "bindings.members", "bindings.condition.expression", "auditConfigs.service", "auditConfigs.auditLogConfigs.logType", "auditConfigs.auditLogConfigs.exemptedMembers"}
	post := func(op Op) Op { op.Method, op.Post = POST, GetIAMPolicy; return op }
	project := []Param{{Name: "project", Type: GCPProject}}
	org := []Param{{Name: "organization", Type: GCPOrganization}}
	accounts := base("gcp.service_accounts", gcpAccountsURL, "cloud:gcp:{project}", append(slices.Clone(project), Param{Name: "page_token", Type: Cursor, Optional: true}), []string{"email", "disabled"})
	accounts.List = &List{Items: "accounts", Kind: KindOther, Next: &Pages{Param: "page_token", Field: "nextPageToken"}, MaxPages: 10}
	keys := base("gcp.service_account_keys", gcpKeysURL, "cloud:gcp:{project}", append(slices.Clone(project), Param{Name: "service_account", Type: GCPServiceAccount}), []string{"name", "keyType", "keyOrigin", "validAfterTime", "validBeforeTime", "disabled"})
	keys.List = &List{Items: "keys", Kind: KindOther}
	return []Op{
		post(base("gcp.project_iam", gcpProjectIAMURL, "cloud:gcp:{project}", project, policy)),
		post(base("gcp.folder_iam", gcpFolderIAMURL, "cloud:gcp:organizations/{organization}", append(slices.Clone(org), Param{Name: "folder", Type: GCPFolder}), policy)),
		post(base("gcp.organization_iam", gcpOrganizationIAMURL, "cloud:gcp:organizations/{organization}", org, policy)),
		accounts, keys,
	}
}

// gcpFake is the token endpoint and Resource Manager: it records each token
// form and every API path, and answers from reply.
type gcpFake struct {
	mu    sync.Mutex
	forms []url.Values
	paths []string
	// posts are each POST's path and body, as sent.
	posts  []string
	token  *server
	api    *server
	reply  func(r *http.Request) (int, string)
	tokens int
	// quota is the X-Goog-User-Project the fake accepts, "" for none;
	// quotas records each request's header, "" when absent.
	quota  string
	quotas []string
	// tokenQuota says the token endpoint was sent a quota header.
	tokenQuota bool
}

func newGCPWorld(t *testing.T, roots ...string) (*world, *gcpFake) {
	w := newWorld(t)
	w.ops = append(gcpTestOps(), gcpIAMTestOps()...)
	w.scope.roots = append(w.scope.roots, roots...)
	f := &gcpFake{}
	cert := w.leaf([]string{"oauth2.googleapis.com"}, time.Now().Add(time.Hour), false)
	f.token = w.serve("oauth2.googleapis.com", "142.250.0.11", 443, &cert, func(rw http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		f.mu.Lock()
		f.forms = append(f.forms, r.PostForm)
		f.tokenQuota = f.tokenQuota || r.Header.Get("X-Goog-User-Project") != ""
		f.tokens++
		n := f.tokens
		f.mu.Unlock()
		jsonReply(200, fmt.Sprintf(`{"access_token":"gcp-access-token-%d-0123456789","token_type":"Bearer","expires_in":3600,"scope":%q}`, n, gcpScope))(rw, r)
	})
	api := func(rw http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.paths = append(f.paths, r.URL.Path+"?"+r.URL.RawQuery)
		if r.Method == http.MethodPost {
			f.posts = append(f.posts, r.URL.Path+" "+string(body))
		}
		f.quotas = append(f.quotas, r.Header.Get("X-Goog-User-Project"))
		reply, quota := f.reply, f.quota
		f.mu.Unlock()
		// The two POSTs Google Cloud takes from scheck are the policy read
		// and the credential check, each with its literal body; every
		// other request is a GET with none.
		post := r.Method == http.MethodPost && r.Header.Get("Content-Type") == "application/json" &&
			(strings.HasSuffix(r.URL.Path, ":getIamPolicy") && string(body) == `{"options":{"requestedPolicyVersion":3}}` ||
				strings.HasSuffix(r.URL.Path, ":testIamPermissions") && string(body) == postClasses[TestIAMPermissions].body)
		get := r.Method == http.MethodGet && len(body) == 0
		// A quota header is a refusal unless the test declared that one.
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer gcp-access-token-") || !post && !get || r.Header.Get("X-Goog-User-Project") != quota {
			jsonReply(401, `{}`)(rw, r)
			return
		}
		status, out := reply(r)
		jsonReply(status, out)(rw, r)
	}
	apiCert := w.leaf([]string{"cloudresourcemanager.googleapis.com"}, time.Now().Add(time.Hour), false)
	f.api = w.serve("cloudresourcemanager.googleapis.com", "142.250.0.12", 443, &apiCert, api)
	iamCert := w.leaf([]string{"iam.googleapis.com"}, time.Now().Add(time.Hour), false)
	w.serve("iam.googleapis.com", "142.250.0.13", 443, &iamCert, api)
	return w, f
}

func (f *gcpFake) postsSent() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.posts)
}

func (f *gcpFake) apiPaths() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.paths)
}

func (f *gcpFake) tokenForms() []url.Values {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.forms)
}

// gcpServiceAccount writes a service-account key file and returns its PEM.
func gcpServiceAccount(t *testing.T, w *world) string {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	pemKey := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	raw, _ := json.Marshal(map[string]string{"type": "service_account", "client_email": "scheck@example-sec.iam.gserviceaccount.com", "private_key_id": "kid1", "private_key": pemKey, "quota_project_id": "foreign-quota"})
	wsFile(t, w, string(raw))
	return pemKey
}

func gcpProjectBody(id, number, parent string) string {
	p := ""
	if parent != "" {
		p = fmt.Sprintf(`,"parent":%q`, parent)
	}
	return fmt.Sprintf(`{"name":"projects/%s","projectId":%q,"state":"ACTIVE","displayName":"Prod","labels":{"owner":%q}%s}`, number, id, gcpCanary, p)
}

// gcpSeen is everything a result carries as text: its JSON encodes the
// body as base64, so the body and the detail are added as they are.
func gcpSeen(res Result) string {
	b, _ := json.Marshal(res)
	out := string(b) + res.Detail + res.Reason
	if res.Response != nil {
		out += string(res.Response.Body)
	}
	return out
}

func gcpSend(g *Gate, op, asset string, params map[string]string) Result {
	return g.Send(context.Background(), Request{Op: op, Asset: asset, Params: params, Stage: "recon"})
}

func TestGCPServiceAccountActsAsNobodyWithTheCloudPlatformScope(t *testing.T) {
	w, f := newGCPWorld(t, gcpProjectAsset)
	pemKey := gcpServiceAccount(t, w)
	// Workspace's subject is never read for GCP.
	w.env["SCHECK_WORKSPACE_SUBJECT"] = "admin@example.com"
	f.reply = func(*http.Request) (int, string) {
		return 200, gcpProjectBody("example-prod", "111", "organizations/123456789012")
	}
	g := w.gate()
	res := gcpSend(g, "gcp.root_project", gcpProjectAsset, nil)
	if !res.OK() || res.Response.Status != 200 {
		t.Fatalf("bind: %+v", res)
	}
	var summary map[string]any
	if err := json.Unmarshal(res.Response.Body, &summary); err != nil {
		t.Fatal(err)
	}
	if summary["project"] != "example-prod" || summary["number"] != "111" || summary["credential"] != "service_account" || summary["principal"] != "scheck@example-sec.iam.gserviceaccount.com" || summary["scopes_known"] != true {
		t.Fatalf("summary %v", summary)
	}
	forms := f.tokenForms()
	if len(forms) != 1 || forms[0].Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
		t.Fatalf("forms %v", forms)
	}
	parts := strings.Split(forms[0].Get("assertion"), ".")
	claims, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var c map[string]any
	_ = json.Unmarshal(claims, &c)
	if _, sub := c["sub"]; sub || c["scope"] != gcpScope || c["iss"] != "scheck@example-sec.iam.gserviceaccount.com" {
		t.Fatalf("claims %v", c)
	}
	// The credential's own quota project is never sent (the fake refuses a
	// request carrying the header), and nothing of it is reused.
	if len(g.Successes()) != 0 {
		t.Fatal("a GCP read was kept for reuse")
	}
	audit := w.audit.String()
	if summary["parent"] != "organization" {
		t.Fatalf("parent %v: only its kind is kept", summary["parent"])
	}
	for _, secret := range []string{pemKey, "gcp-access-token-1-0123456789", forms[0].Get("assertion"), gcpCanary, "Prod", "123456789012"} {
		if strings.Contains(audit, secret) || strings.Contains(gcpSeen(res), secret) {
			t.Fatalf("leaked %.20q", secret)
		}
	}
	if !strings.Contains(audit, `"op":"gcp.credential_exchange"`) {
		t.Fatal("the exchange is not audited as its own op")
	}
}

func TestGCPAuthorizedUserRefreshesForTheCloudPlatformScope(t *testing.T) {
	w, f := newGCPWorld(t, gcpProjectAsset)
	wsAuthorized(t, w)
	f.reply = func(*http.Request) (int, string) { return 200, gcpProjectBody("example-prod", "111", "") }
	g := w.gate()
	res := gcpSend(g, "gcp.root_project", gcpProjectAsset, nil)
	if !res.OK() {
		t.Fatalf("%+v", res)
	}
	forms := f.tokenForms()
	if len(forms) != 1 || forms[0].Get("grant_type") != "refresh_token" || forms[0].Get("scope") != gcpScope || forms[0].Get("refresh_token") != refreshSeed {
		t.Fatalf("forms %v", forms)
	}
	for _, secret := range []string{refreshSeed, secretSeed, "gcp-access-token-1-0123456789"} {
		if strings.Contains(w.audit.String(), secret) || strings.Contains(gcpSeen(res), secret) {
			t.Fatalf("leaked %q", secret)
		}
	}
	if strings.Contains(gcpSeen(res), "principal") || !strings.Contains(string(res.Response.Body), `"parent":"none"`) {
		t.Fatal("an authorized_user credential was given a principal")
	}
}

func TestGCPNoCredentialSendsNothing(t *testing.T) {
	w, f := newGCPWorld(t, gcpProjectAsset)
	w.env["GOOGLE_APPLICATION_CREDENTIALS"] = "/nonexistent/adc.json"
	g := w.gate()
	res := gcpSend(g, "gcp.root_project", gcpProjectAsset, nil)
	if res.Reason != "no_credentials" || !res.Repeats || len(f.tokenForms()) != 0 || len(f.apiPaths()) != 0 {
		t.Fatalf("%+v", res)
	}
}

func TestGCPProjectRootBindsOnlyTheDeclaredProject(t *testing.T) {
	w, f := newGCPWorld(t, gcpProjectAsset)
	wsAuthorized(t, w)
	f.reply = func(*http.Request) (int, string) { return 200, gcpProjectBody("other-project", "111", "") }
	g := w.gate()
	res := gcpSend(g, "gcp.root_project", gcpProjectAsset, nil)
	if res.Decision != "unavailable:tenant_binding" || res.Response == nil || res.Response.Body != nil {
		t.Fatalf("%+v", res)
	}
	// Unbound: a project read is refused before anything is sent.
	before := len(f.apiPaths())
	if res := gcpSend(g, "gcp.test_detail", gcpProjectAsset, nil); res.Decision != "refused:tenant_binding" || !res.Repeats || len(f.apiPaths()) != before {
		t.Fatalf("%+v", res)
	}
	// A collector never names the project or organization.
	for _, params := range []map[string]string{{"project": "example-prod"}, {"project": "other-project"}} {
		if res := gcpSend(g, "gcp.root_project", gcpProjectAsset, params); res.Decision != "refused:tenant_binding" {
			t.Fatalf("%v: %+v", params, res)
		}
	}
	if res := gcpSend(g, "gcp.root_organization", gcpProjectAsset, nil); res.Decision != "refused:tenant_binding" {
		t.Fatalf("%+v", res)
	}
	// An organization that is not declared is no asset of the gate's.
	if res := gcpSend(g, "gcp.root_organization", gcpOrgAsset, nil); res.Decision != "refused:out_of_scope" {
		t.Fatalf("%+v", res)
	}
}

// A project the operator did not declare is never bound as a root, even
// with an organization root declared that Under would place it in.
func TestGCPUndeclaredProjectIsNoRoot(t *testing.T) {
	w, f := newGCPWorld(t, gcpOrgAsset)
	wsAuthorized(t, w)
	f.reply = gcpOrgReply
	g := w.gate()
	for _, op := range []string{"gcp.root_project", "gcp.test_detail"} {
		if res := gcpSend(g, op, "cloud:gcp:foreign-project", nil); res.Decision != "refused:out_of_scope" || !res.Repeats {
			t.Fatalf("%s: %+v", op, res)
		}
	}
	if len(f.apiPaths()) != 0 || len(f.tokenForms()) != 0 {
		t.Fatal("an undeclared project reached Google")
	}
}

// A value redact_extra names in the bind summary the gate writes (the
// service account's email): redacted, the principal dropped, the hit kept.
func TestGCPBindSummaryIsRedacted(t *testing.T) {
	w, f := newGCPWorld(t, gcpProjectAsset)
	w.extra = append(w.extra, `example-sec`)
	gcpServiceAccount(t, w)
	f.reply = func(*http.Request) (int, string) { return 200, gcpProjectBody("example-prod", "111", "") }
	g := w.gate()
	res := gcpSend(g, "gcp.root_project", gcpProjectAsset, nil)
	if !res.OK() {
		t.Fatalf("%+v", res)
	}
	if strings.Contains(gcpSeen(res), "example-sec") || strings.Contains(w.audit.String(), "example-sec") {
		t.Fatal("the redacted email reached the result or the audit log")
	}
	var summary map[string]any
	_ = json.Unmarshal(res.Response.Body, &summary)
	if _, has := summary["principal"]; has || summary["scopes_known"] != false || summary["project"] != "example-prod" {
		t.Fatalf("summary %v", summary)
	}
	if len(res.Response.Redactions) == 0 || !strings.Contains(w.audit.String(), `"redactions":`) {
		t.Fatalf("the redaction was not counted: %+v", res.Response.Redactions)
	}
}

// gcpOrgReply is an organization of two pages of direct projects (the
// second empty but for a cursor, then a third), one excluded project, one
// folder holding one project, and nothing else.
func gcpOrgReply(r *http.Request) (int, string) {
	q := r.URL.Query()
	switch {
	case r.URL.Path == "/v3/organizations/123456789012":
		return 200, `{"name":"organizations/123456789012","state":"ACTIVE","displayName":"example.com"}`
	case r.URL.Path == "/v3/projects" && q.Get("parent") == "organizations/123456789012":
		switch q.Get("pageToken") {
		case "":
			return 200, `{"projects":[` + strings.TrimSuffix(gcpProjectBody("example-prod", "111", "organizations/123456789012"), "") + `,` + gcpProjectBody("example-secret", "222", "organizations/123456789012") + `],"nextPageToken":"p2"}`
		case "p2":
			return 200, `{"nextPageToken":"p3"}`
		case "p3":
			return 200, `{"projects":[` + gcpProjectBody("example-dev", "333", "organizations/123456789012") + `]}`
		}
	case r.URL.Path == "/v3/folders" && q.Get("parent") == "organizations/123456789012":
		return 200, `{"folders":[{"name":"folders/77","parent":"organizations/123456789012","state":"ACTIVE","displayName":"Team"}]}`
	case r.URL.Path == "/v3/projects" && q.Get("parent") == "folders/77":
		return 200, `{"projects":[` + gcpProjectBody("example-team", "444", "folders/77") + `]}`
	case r.URL.Path == "/v3/folders" && q.Get("parent") == "folders/77":
		return 200, `{}`
	case strings.HasSuffix(r.URL.Path, "/detail"):
		return 200, `{"name":"projects/x"}`
	}
	return 404, `{}`
}

// gcpWalk reads one parent's list whole, page by page.
func gcpWalk(t *testing.T, g *Gate, op, parent string) []Result {
	t.Helper()
	var out []Result
	req := Request{Op: op, Asset: gcpOrgAsset, Params: map[string]string{"parent": parent}, Stage: "recon"}
	for range 10 {
		res := g.Send(context.Background(), req)
		out = append(out, res)
		if !res.OK() || res.Response.Population == nil || !res.Response.Population.More {
			return out
		}
		req.NextOf = res.RequestID
	}
	return out
}

func TestGCPOrganizationWalkAdmitsOnlyWhatItReturned(t *testing.T) {
	w, f := newGCPWorld(t, gcpOrgAsset)
	w.scope.excluded = map[string]string{"cloud:gcp:example-secret": "exclude[0]"}
	wsAuthorized(t, w)
	f.reply = gcpOrgReply
	g := w.gate()
	if res := gcpSend(g, "gcp.root_organization", gcpOrgAsset, nil); !res.OK() || !strings.Contains(string(res.Response.Body), `"organization":"123456789012"`) {
		t.Fatalf("bind: %+v", res)
	}
	// Before the walk is whole, no project is read.
	if res := gcpSend(g, "gcp.test_detail", gcpOrgAsset, map[string]string{"project": "example-prod"}); res.Decision != "unavailable:exclusion_unknown" || !res.Repeats {
		t.Fatalf("%+v", res)
	}
	// A folder the walk has not returned is not a parent.
	if res := gcpSend(g, "gcp.projects", gcpOrgAsset, map[string]string{"parent": "folders/77"}); res.Decision != "refused:tenant_binding" {
		t.Fatalf("%+v", res)
	}
	pages := gcpWalk(t, g, "gcp.projects", "organizations/123456789012")
	if len(pages) != 3 {
		t.Fatalf("paged %d times: %+v", len(pages), pages)
	}
	var kept []string
	for _, p := range pages {
		var items []map[string]any
		_ = json.Unmarshal(p.Response.Body, &items)
		for _, it := range items {
			kept = append(kept, it["projectId"].(string))
			if _, ok := it["labels"]; ok {
				t.Fatal("a dropped field was kept")
			}
		}
	}
	if !slices.Equal(kept, []string{"example-prod", "example-dev"}) {
		t.Fatalf("kept %v", kept)
	}
	if d := pages[0].Response.Population.Dropped; len(d) != 1 || d[0].Rule != "exclude[0]" || d[0].Count != 1 {
		t.Fatalf("dropped %+v", d)
	}
	if res := gcpSend(g, "gcp.test_detail", gcpOrgAsset, map[string]string{"project": "example-prod"}); res.Decision != "unavailable:exclusion_unknown" {
		t.Fatalf("the walk is whole before its folders were read: %+v", res)
	}
	gcpWalk(t, g, "gcp.folders", "organizations/123456789012")
	gcpWalk(t, g, "gcp.projects", "folders/77")
	if res := gcpSend(g, "gcp.test_detail", gcpOrgAsset, map[string]string{"project": "example-team"}); res.Decision != "unavailable:exclusion_unknown" {
		t.Fatalf("a folder's folders were not read: %+v", res)
	}
	gcpWalk(t, g, "gcp.folders", "folders/77")
	for _, p := range []string{"example-prod", "example-dev", "example-team"} {
		if res := gcpSend(g, "gcp.test_detail", gcpOrgAsset, map[string]string{"project": p}); !res.OK() {
			t.Fatalf("%s: %+v", p, res)
		}
	}
	// The excluded project was dropped before anything was stored: the
	// audit counts it by its exclude entry, never by name.
	if strings.Contains(w.audit.String(), "example-secret") || strings.Contains(w.audit.String(), gcpCanary) {
		t.Fatal("the audit log names an excluded project or a dropped field")
	}
	tokens := len(f.tokenForms())
	before := len(f.apiPaths())
	// Excluded and foreign projects are refused and never sent.
	for _, tc := range []struct{ project, decision string }{
		{"example-secret", "refused:excluded"},
		{"foreign-project", "refused:tenant_binding"},
	} {
		if res := gcpSend(g, "gcp.test_detail", gcpOrgAsset, map[string]string{"project": tc.project}); res.Decision != tc.decision {
			t.Fatalf("%s: %+v", tc.project, res)
		}
	}
	if len(f.apiPaths()) != before || len(f.tokenForms()) != tokens {
		t.Fatal("a refused project reached Google")
	}
	for _, p := range f.apiPaths() {
		if strings.Contains(p, "example-secret") || strings.Contains(p, "foreign-project") {
			t.Fatalf("contacted %s", p)
		}
	}
	// A new bind forgets the walk.
	gcpSend(g, "gcp.root_organization", gcpOrgAsset, nil)
	if res := gcpSend(g, "gcp.test_detail", gcpOrgAsset, map[string]string{"project": "example-prod"}); res.Decision != "unavailable:exclusion_unknown" {
		t.Fatalf("%+v", res)
	}
}

func TestGCPWalkCutIsNeverWhole(t *testing.T) {
	w, f := newGCPWorld(t, gcpOrgAsset)
	wsAuthorized(t, w)
	f.reply = func(r *http.Request) (int, string) {
		if r.URL.Path == "/v3/projects" {
			// A page that names a project under another parent.
			return 200, `{"projects":[` + gcpProjectBody("example-prod", "111", "organizations/999") + `]}`
		}
		return gcpOrgReply(r)
	}
	g := w.gate()
	gcpSend(g, "gcp.root_organization", gcpOrgAsset, nil)
	if res := gcpWalk(t, g, "gcp.projects", "organizations/123456789012"); res[0].Decision != "unavailable:malformed_response" {
		t.Fatalf("%+v", res[0])
	}
	f.reply = func(r *http.Request) (int, string) {
		if r.URL.Path == "/v3/folders" {
			return 200, `{}`
		}
		return gcpOrgReply(r)
	}
	gcpWalk(t, g, "gcp.folders", "organizations/123456789012")
	if res := gcpSend(g, "gcp.test_detail", gcpOrgAsset, map[string]string{"project": "example-prod"}); res.Decision != "unavailable:exclusion_unknown" {
		t.Fatalf("%+v", res)
	}
}

func TestGCPErrorsAreClassifiedByReason(t *testing.T) {
	for _, tc := range []struct {
		name, body   string
		status       int
		decision     string
		reason       string
		repeatsLater bool
	}{
		{"api off in the project read", `{"error":{"code":403,"status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"SERVICE_DISABLED","metadata":{"consumer":"projects/111","service":"cloudresourcemanager.googleapis.com"}}]}}`, 403, "unavailable:api_disabled", "unavailable:api_disabled", false},
		{"compute off in the project read, legacy and ErrorInfo together", `{"error":{"code":403,"message":"Compute Engine API has not been used","errors":[{"message":"x","domain":"usageLimits","reason":"accessNotConfigured","extendedHelp":"https://console.developers.google.com"}],"status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"SERVICE_DISABLED","domain":"googleapis.com","metadata":{"consumer":"projects/111","service":"compute.googleapis.com"}}]}}`, 403, "unavailable:api_disabled", "unavailable:api_disabled", false},
		{"api off in the quota project", `{"error":{"code":403,"details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"SERVICE_DISABLED","metadata":{"consumer":"projects/764086051850","service":"cloudresourcemanager.googleapis.com"}}]}}`, 403, "unavailable:quota_project", "unavailable:quota_project", true},
		{"user project denied", `{"error":{"code":403,"details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"USER_PROJECT_DENIED"}]}}`, 403, "unavailable:quota_project", "unavailable:quota_project", true},
		{"permission", `{"error":{"code":403,"message":"` + gcpCanary + `","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"IAM_PERMISSION_DENIED","metadata":{"permission":"resourcemanager.projects.get"}}]}}`, 403, "sent", "insufficient_permission:resourcemanager.projects.get", false},
		{"permission named oddly", `{"error":{"code":403,"details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"IAM_PERMISSION_DENIED","metadata":{"permission":"x y"}}]}}`, 403, "sent", "insufficient_permission:gcp.test_detail", false},
		{"token scope", `{"error":{"code":403,"details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"ACCESS_TOKEN_SCOPE_INSUFFICIENT"}]}}`, 403, "unavailable:token_scope", "unavailable:token_scope", false},
		{"unrecognized 403", `{"error":{"code":403,"message":"The caller does not have permission"}}`, 403, "unavailable:forbidden_unrecognized", "unavailable:forbidden_unrecognized", false},
		{"not json", `<html>denied</html>`, 403, "unavailable:forbidden_unrecognized", "unavailable:forbidden_unrecognized", false},
		{"rate limit in details", `{"error":{"code":403,"details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"RATE_LIMIT_EXCEEDED"}]}}`, 403, "sent", "limit_reached", true},
		{"compute rate limit", `{"error":{"errors":[{"reason":"rateLimitExceeded"}]}}`, 403, "sent", "limit_reached", true},
		{"server error", `{"error":{"code":500}}`, 500, "unavailable:server_error", "unavailable:server_error", false},
		{"bad request", `{"error":{"code":400,"status":"INVALID_ARGUMENT"}}`, 400, "unavailable:http_status", "unavailable:http_status", false},
		{"absent, not asked to exist", `{"error":{"code":404}}`, 404, "sent", "", false},
		{"storage rate limit", `{"error":{"errors":[{"domain":"usageLimits","reason":"rateLimitExceeded"}]}}`, 429, "sent", "limit_reached", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, f := newGCPWorld(t, gcpProjectAsset)
			wsAuthorized(t, w)
			f.reply = func(r *http.Request) (int, string) {
				if strings.HasSuffix(r.URL.Path, "/detail") {
					return tc.status, tc.body
				}
				return 200, gcpProjectBody("example-prod", "111", "")
			}
			g := w.gate()
			if res := gcpSend(g, "gcp.root_project", gcpProjectAsset, nil); !res.OK() {
				t.Fatalf("bind %+v", res)
			}
			res := gcpSend(g, "gcp.test_detail", gcpProjectAsset, nil)
			if !strings.HasPrefix(res.Decision, tc.decision) || res.Reason != tc.reason {
				t.Fatalf("got %s / %s (%s)", res.Decision, res.Reason, res.Detail)
			}
			if strings.Contains(gcpSeen(res), gcpCanary) || strings.Contains(w.audit.String(), gcpCanary) {
				t.Fatal("an error body's text was kept")
			}
			next := gcpSend(g, "gcp.test_detail", gcpProjectAsset, nil)
			if tc.repeatsLater != (strings.HasPrefix(next.Decision, "refused:") || next.Decision == "unavailable:quota_project" && next.Repeats) {
				t.Fatalf("later read: %+v", next)
			}
		})
	}
}

func TestGCPUnauthorizedClearsTheBinding(t *testing.T) {
	w, f := newGCPWorld(t, gcpProjectAsset)
	wsAuthorized(t, w)
	calls := 0
	f.reply = func(r *http.Request) (int, string) {
		calls++
		return 200, gcpProjectBody("example-prod", "111", "")
	}
	g := w.gate()
	gcpSend(g, "gcp.root_project", gcpProjectAsset, nil)
	g.gcp[gcpProjectAsset].credential.value = "Bearer revoked"
	if res := gcpSend(g, "gcp.test_detail", gcpProjectAsset, nil); res.Reason != "refused" {
		t.Fatalf("%+v", res)
	}
	if res := gcpSend(g, "gcp.test_detail", gcpProjectAsset, nil); res.Decision != "refused:tenant_binding" {
		t.Fatalf("binding survived a 401: %+v", res)
	}
}

func TestGCPExpiredTokenNeedsANewBind(t *testing.T) {
	w, f := newGCPWorld(t, gcpProjectAsset)
	wsAuthorized(t, w)
	f.reply = func(*http.Request) (int, string) { return 200, gcpProjectBody("example-prod", "111", "") }
	g := w.gate()
	gcpSend(g, "gcp.root_project", gcpProjectAsset, nil)
	start := time.Now()
	g.now = func() time.Time { return start.Add(2 * time.Hour) }
	if res := gcpSend(g, "gcp.test_detail", gcpProjectAsset, nil); res.Decision != "unavailable:bootstrap_required" || !res.Repeats {
		t.Fatalf("%+v", res)
	}
	if res := gcpSend(g, "gcp.test_detail", gcpProjectAsset, nil); res.Decision != "unavailable:bootstrap_required" {
		t.Fatalf("%+v", res)
	}
	if res := gcpSend(g, "gcp.root_project", gcpProjectAsset, nil); !res.OK() || len(f.tokenForms()) != 2 {
		t.Fatalf("%+v", res)
	}
	if res := gcpSend(g, "gcp.test_detail", gcpProjectAsset, nil); !res.OK() {
		t.Fatalf("%+v", res)
	}
}

func TestGCPProviderIsPinned(t *testing.T) {
	if p := providers["gcp"]; !slices.Equal(p.hosts, []string{"cloudresourcemanager.googleapis.com", "iam.googleapis.com", "compute.googleapis.com", "sqladmin.googleapis.com",
		"storage.googleapis.com", "logging.googleapis.com", "orgpolicy.googleapis.com"}) || p.rate != providers["google"].rate || p.concurrency != providers["google"].concurrency {
		t.Fatalf("%+v", p)
	}
	reg, err := NewRegistry(append(gcpTestOps(), gcpIAMTestOps()...)...)
	if err != nil {
		t.Fatal(err)
	}
	token := reg.ops[gcpTokenID]
	if token == nil || token.Provider != "google" || token.URL != workspaceTokenURL || token.Class != CredentialExchange {
		t.Fatalf("%+v", token)
	}
	for id, c := range reg.ops {
		post := c.Method == POST && c.Post == GetIAMPolicy && strings.HasSuffix(c.URL, ":getIamPolicy")
		if c.Auth == GCPADC && (!c.google || !c.projectFirst || c.Method != GET && !post) {
			t.Fatalf("%s is not a projected Google GET or policy read", id)
		}
	}
}

func TestGCPOpInvariants(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(ops []Op) []Op
		want string
	}{
		{"a POST", func(ops []Op) []Op { ops[0].Method = POST; return ops }, "POST is allowed only"},
		{"another host", func(ops []Op) []Op {
			ops[4].URL = "https://bigquery.googleapis.com/bigquery/v2/projects/{project}/datasets"
			return ops
		}, "not a literal host"},
		{"gcp without the binding", func(ops []Op) []Op { ops[4].Auth = NoAuth; return ops }, "GCP reads require"},
		{"the binding elsewhere", func(ops []Op) []Op {
			ops[4].Provider, ops[4].URL = "google", "https://admin.googleapis.com/v3/projects/{project}/detail"
			return ops
		}, "invalid compiled GCP read"},
		{"a project parameter elsewhere", func(ops []Op) []Op {
			ops[0].ID, ops[0].Provider, ops[0].Auth, ops[0].URL = "x.read", "google", NoAuth, "https://admin.googleapis.com/v3/projects/{project}"
			return ops
		}, "GCP parameters require"},
		{"another parameter", func(ops []Op) []Op {
			ops[4].Params = append(ops[4].Params, Param{Name: "page", Type: Count, Optional: true})
			ops[4].URL += "?page={page}"
			return ops
		}, "takes only project"},
		{"another query", func(ops []Op) []Op { ops[4].URL += "?filter=all"; return ops }, "unsupported GCP query"},
		{"a list without a parent", func(ops []Op) []Op {
			ops[4].List = &List{Items: "items", Kind: KindOther, Next: &Pages{Param: "page_token", Field: "nextPageToken"}, MaxPages: 10}
			ops[4].Params = append(ops[4].Params, Param{Name: "page_token", Type: Cursor, Optional: true})
			ops[4].URL += "?pageToken={page_token}"
			return ops
		}, "takes a parent"},
		{"eleven pages", func(ops []Op) []Op { ops[2].List.MaxPages = 11; return ops }, "at most 10 pages"},
		{"a second project walk", func(ops []Op) []Op {
			second := ops[2]
			second.ID = "gcp.projects_again"
			l := *second.List
			second.List = &l
			return append(ops, second)
		}, "already walks"},
		{"the bind keeps too little", func(ops []Op) []Op { ops[0].Keep = []string{"name"}; return ops }, "keeps its name"},
		{"a project read naming a parent", func(ops []Op) []Op {
			ops[4].Params = append(ops[4].Params, Param{Name: "parent", Type: GCPParent})
			ops[4].URL += "?parent={parent}"
			return ops
		}, "names its project and nothing else"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ops := tc.edit(gcpTestOps())
			_, err := NewRegistry(ops...)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

// A mistyped organization number: Google answers 404, which is never
// "nothing there", and the reason names the permission.
func TestGCPBindNotShownNamesThePermission(t *testing.T) {
	w, f := newGCPWorld(t, gcpOrgAsset)
	wsAuthorized(t, w)
	f.reply = func(*http.Request) (int, string) { return 404, `{"error":{"code":404,"status":"NOT_FOUND"}}` }
	g := w.gate()
	res := g.Send(context.Background(), Request{Op: "gcp.root_organization", Asset: gcpOrgAsset, Stage: "recon", Exists: true})
	if res.Reason != "insufficient_permission:resourcemanager.organizations.get" {
		t.Fatalf("%+v", res)
	}
}

// gcpNetworkTestOps are step 3's reads as the collector declares them: a
// project's firewall rules, its aggregated instances and the Cloud SQL
// instances, each a GET list.
func gcpNetworkTestOps() []Op {
	list := func(id, u, scoped, warnings string, keep []string) Op {
		op := Op{ID: id, Provider: "gcp", Method: GET, URL: u, Subject: "cloud:gcp:{project}", Level: Observe, Auth: GCPADC,
			Params: []Param{{Name: "project", Type: GCPProject}, {Name: "page_token", Type: Cursor, Optional: true}},
			Accept: []string{"application/json"}, Keep: keep, MaxBytes: 1 << 20}
		op.List = &List{Items: "items", Kind: KindOther, Scoped: scoped, Warnings: warnings, Next: &Pages{Param: "page_token", Field: "nextPageToken"}, MaxPages: 10}
		return op
	}
	return []Op{
		list("gcp.firewalls", gcpFirewallsURL, "", "", []string{"name", "sourceRanges", "allowed.IPProtocol", "allowed.ports"}),
		list("gcp.instances", gcpInstancesURL, "instances", "unreachables", []string{"name", "status"}),
		list("gcp.sql_instances", gcpSQLInstancesURL, "", "warnings", []string{"name", "settings.ipConfiguration.authorizedNetworks.value"}),
	}
}

// Step 3's lists through the gate: only declared GETs to the two declared
// hosts, for projects the walk returned; an aggregated list is flattened
// across its scopes, and a scope or provider warning leaves the population
// incomplete; dropped fields never pass; the API off in the project read is
// that read's, not the session's.
func TestGCPNetworkListsAreProjectedAndMarked(t *testing.T) {
	w, f := newGCPWorld(t, gcpOrgAsset)
	w.ops = append(w.ops, gcpNetworkTestOps()...)
	w.scope.excluded = map[string]string{"cloud:gcp:example-secret": "exclude[0]"}
	for i, host := range []string{"compute.googleapis.com", "sqladmin.googleapis.com"} {
		cert := w.leaf([]string{host}, time.Now().Add(time.Hour), false)
		w.serve(host, fmt.Sprintf("142.250.0.%d", 20+i), 443, &cert, f.api.reply)
	}
	wsAuthorized(t, w)
	var unreachable, warned, disabled bool
	f.reply = func(r *http.Request) (int, string) {
		switch {
		case r.URL.Path == "/compute/v1/projects/example-prod/global/firewalls":
			return 200, `{"items":[{"name":"ssh","description":"` + gcpCanary + `","sourceRanges":["0.0.0.0/0"],"allowed":[{"IPProtocol":"tcp","ports":["22"]}]}]}`
		case r.URL.Path == "/compute/v1/projects/example-prod/aggregated/instances" && r.URL.Query().Get("pageToken") == "":
			body := `{"items":{"zones/b":{"instances":[{"name":"b1","status":"RUNNING","metadata":{"items":[{"key":"k","value":"` + gcpCanary + `"}]}}]},` +
				`"zones/a":{"instances":[{"name":"a1","status":"TERMINATED"}]},"zones/c":{"warning":{"code":"NO_RESULTS_ON_PAGE"}}`
			if unreachable {
				body += `,"zones/d":{"warning":{"code":"UNREACHABLE"}}`
			}
			return 200, body + `},"nextPageToken":"n2"}`
		case r.URL.Path == "/compute/v1/projects/example-prod/aggregated/instances":
			return 200, `{"items":{"zones/e":{"instances":[{"name":"e1","status":"RUNNING"}]}}}`
		case r.URL.Path == "/v1/projects/example-prod/instances":
			if disabled {
				return 403, `{"error":{"code":403,"details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"SERVICE_DISABLED","metadata":{"consumer":"projects/111","service":"sqladmin.googleapis.com"}}]}}`
			}
			if warned {
				return 200, `{"items":[],"warnings":[{"code":"REGION_UNREACHABLE","message":"x"}]}`
			}
			return 200, `{"items":[{"name":"main","rootPassword":"` + gcpCanary + `","settings":{"ipConfiguration":{"authorizedNetworks":[{"value":"0.0.0.0/0","name":"` + gcpCanary + `"}]}}}]}`
		}
		return gcpOrgReply(r)
	}
	g := w.gate()
	if res := gcpSend(g, "gcp.root_organization", gcpOrgAsset, nil); !res.OK() {
		t.Fatalf("bind: %+v", res)
	}
	// Not yet walked: no project list is sent.
	before := len(f.apiPaths())
	if res := gcpSend(g, "gcp.firewalls", gcpOrgAsset, map[string]string{"project": "example-prod"}); res.OK() || len(f.apiPaths()) != before {
		t.Fatalf("%+v", res)
	}
	gcpWalk(t, g, "gcp.projects", "organizations/123456789012")
	gcpWalk(t, g, "gcp.folders", "organizations/123456789012")
	gcpWalk(t, g, "gcp.projects", "folders/77")
	gcpWalk(t, g, "gcp.folders", "folders/77")
	// A project the walk did not return, and an excluded one: never sent.
	before = len(f.apiPaths())
	for _, p := range []string{"example-secret", "elsewhere"} {
		if res := gcpSend(g, "gcp.sql_instances", gcpOrgAsset, map[string]string{"project": p}); res.OK() || res.Sent {
			t.Fatalf("%s: %+v", p, res)
		}
	}
	if len(f.apiPaths()) != before {
		t.Fatal(f.apiPaths()[before:])
	}
	fw := gcpSend(g, "gcp.firewalls", gcpOrgAsset, map[string]string{"project": "example-prod"})
	if !fw.OK() || string(fw.Response.Body) != `[{"allowed":[{"IPProtocol":"tcp","ports":["22"]}],"name":"ssh","sourceRanges":["0.0.0.0/0"]}]` || len(fw.Response.Population.Incomplete) != 0 {
		t.Fatalf("%+v %s", fw, fw.Response.Body)
	}
	read := func() []Result {
		var out []Result
		res := gcpSend(g, "gcp.instances", gcpOrgAsset, map[string]string{"project": "example-prod"})
		for {
			out = append(out, res)
			if !res.OK() || res.Response.Population == nil || !res.Response.Population.More {
				return out
			}
			res = g.Send(context.Background(), Request{Op: "gcp.instances", Asset: gcpOrgAsset, Params: map[string]string{"project": "example-prod"}, NextOf: res.RequestID, Stage: "recon"})
		}
	}
	pages := read()
	if len(pages) != 2 || string(pages[0].Response.Body) != `[{"name":"a1","status":"TERMINATED"},{"name":"b1","status":"RUNNING"}]` || string(pages[1].Response.Body) != `[{"name":"e1","status":"RUNNING"}]` ||
		len(pages[0].Response.Population.Incomplete) != 0 {
		t.Fatalf("%+v", pages)
	}
	unreachable = true
	if pages := read(); !slices.Contains(pages[0].Response.Population.Incomplete, "scope_warning") {
		t.Fatalf("%+v", pages[0].Response.Population)
	}
	sql := gcpSend(g, "gcp.sql_instances", gcpOrgAsset, map[string]string{"project": "example-prod"})
	if !sql.OK() || string(sql.Response.Body) != `[{"name":"main","settings":{"ipConfiguration":{"authorizedNetworks":[{"value":"0.0.0.0/0"}]}}}]` {
		t.Fatalf("%+v %s", sql, sql.Response.Body)
	}
	warned = true
	if sql := gcpSend(g, "gcp.sql_instances", gcpOrgAsset, map[string]string{"project": "example-prod"}); !slices.Contains(sql.Response.Population.Incomplete, "provider_warning") {
		t.Fatalf("%+v", sql.Response.Population)
	}
	disabled = true
	if sql := gcpSend(g, "gcp.sql_instances", gcpOrgAsset, map[string]string{"project": "example-prod"}); sql.Reason != "unavailable:api_disabled" {
		t.Fatalf("%+v", sql)
	}
	// The API off in one project stops nothing else.
	if fw := gcpSend(g, "gcp.firewalls", gcpOrgAsset, map[string]string{"project": "example-prod"}); !fw.OK() {
		t.Fatalf("%+v", fw)
	}
	for _, p := range f.apiPaths() {
		if strings.Contains(p, "example-secret") || strings.Contains(p, "elsewhere") {
			t.Fatalf("sent %s", p)
		}
	}
	if strings.Contains(w.audit.String(), gcpCanary) || strings.Contains(gcpSeen(sql)+gcpSeen(fw)+gcpSeen(pages[0]), gcpCanary) {
		t.Fatal("a dropped field passed")
	}
	if posts := f.postsSent(); len(posts) != 0 {
		t.Fatalf("posted %v", posts)
	}
}

func gcpStorageTestOps() []Op {
	op := func(id, u string, params []Param, keep []string) Op {
		return Op{ID: id, Provider: "gcp", Method: GET, URL: u, Subject: "cloud:gcp:{project}", Level: Observe, Auth: GCPADC, Params: params,
			Accept: []string{"application/json"}, Keep: keep, MaxBytes: 1 << 20}
	}
	paged := []Param{{Name: "project", Type: GCPProject}, {Name: "page_token", Type: Cursor, Optional: true}}
	list := func(id, u, items string, keep []string) Op {
		o := op(id, u, paged, keep)
		o.List = &List{Items: items, Kind: KindOther, Next: &Pages{Param: "page_token", Field: "nextPageToken"}, MaxPages: 10}
		return o
	}
	return []Op{
		list("gcp.buckets", gcpBucketsURL, "items", []string{"name", "iamConfiguration.publicAccessPrevention", "versioning", "acl.entity"}),
		op("gcp.bucket_iam", gcpBucketIAMURL, []Param{{Name: "project", Type: GCPProject}, {Name: "bucket", Type: GCPBucket}}, []string{"bindings.role", "bindings.members"}),
		list("gcp.logging_sinks", gcpSinksURL, "sinks", []string{"name", "disabled", "filter", "exclusions.name", "exclusions.filter", "exclusions.disabled"}),
		list("gcp.logging_exclusions", gcpExclusionsURL, "exclusions", []string{"name", "filter", "disabled"}),
		op("gcp.org_policy_pap", gcpOrgPolicyPAPURL, []Param{{Name: "project", Type: GCPProject}}, []string{"spec.rules.enforce", "spec.rules.condition.presence_only"}),
	}
}

// Step 4's reads through the gate (docs/spec/gcp-collector.md, "Reads and
// projections", "Admission of parameters"): only declared GETs to the
// storage, logging and organization policy hosts, for projects the walk
// returned; a bucket's policy only for a bucket its project's current list
// returned; a bucket's labels and a sink's destination and writer identity
// dropped; a seeded secret in a kept filter redacted.
func TestGCPStorageAndLoggingReadsAreAdmittedAndProjected(t *testing.T) {
	w, f := newGCPWorld(t, gcpOrgAsset)
	w.ops = append(w.ops, gcpStorageTestOps()...)
	w.scope.excluded = map[string]string{"cloud:gcp:example-secret": "exclude[0]"}
	for i, host := range []string{"storage.googleapis.com", "logging.googleapis.com", "orgpolicy.googleapis.com"} {
		cert := w.leaf([]string{host}, time.Now().Add(time.Hour), false)
		w.serve(host, fmt.Sprintf("142.250.0.%d", 30+i), 443, &cert, f.api.reply)
	}
	wsAuthorized(t, w)
	second := false
	f.reply = func(r *http.Request) (int, string) {
		switch r.URL.Path {
		case "/storage/v1/b":
			if r.URL.Query().Get("project") == "example-dev" {
				return 200, `{"items":[{"name":"dev-only"}]}`
			}
			if second {
				return 200, `{"items":[{"name":"other"}]}`
			}
			return 200, `{"items":[{"name":"exports","labels":{"x":"` + gcpCanary + `"},"iamConfiguration":{"publicAccessPrevention":"inherited"},"versioning":"x","acl":[{"entity":"allUsers","email":"` + gcpCanary + `"}]}]}`
		case "/storage/v1/b/exports/iam":
			return 200, `{"etag":"` + gcpCanary + `","bindings":[{"role":"roles/storage.objectViewer","members":["allUsers"]}]}`
		case "/v2/projects/example-prod/sinks":
			return 200, `{"sinks":[{"name":"_Default","destination":"storage.googleapis.com/` + gcpCanary + `","writerIdentity":"serviceAccount:` + gcpCanary + `","filter":"LOG_ID(\"stdout\")",` +
				`"exclusions":[{"name":"drop","filter":"labels.k=\"` + gcpPolicySecret + `\"","description":"` + gcpCanary + `"}]}]}`
		case "/v2/projects/example-prod/exclusions":
			return 200, `{"exclusions":[{"name":"e","filter":"LOG_ID(\"x\")","description":"` + gcpCanary + `"}]}`
		case "/v2/projects/example-prod/policies/storage.publicAccessPrevention:getEffectivePolicy":
			return 200, `{"name":"x","etag":"` + gcpCanary + `","spec":{"rules":[{"enforce":true,"condition":{"title":"` + gcpCanary + `"}}]}}`
		}
		return gcpOrgReply(r)
	}
	g := w.gate()
	if res := gcpSend(g, "gcp.root_organization", gcpOrgAsset, nil); !res.OK() {
		t.Fatalf("bind: %+v", res)
	}
	gcpWalk(t, g, "gcp.projects", "organizations/123456789012")
	gcpWalk(t, g, "gcp.folders", "organizations/123456789012")
	gcpWalk(t, g, "gcp.projects", "folders/77")
	gcpWalk(t, g, "gcp.folders", "folders/77")
	prod := map[string]string{"project": "example-prod"}
	// A bucket before any bucket list: refused, never sent.
	before := len(f.apiPaths())
	if res := gcpSend(g, "gcp.bucket_iam", gcpOrgAsset, map[string]string{"project": "example-prod", "bucket": "exports"}); res.Decision != "refused:tenant_binding" || res.Reason != "unavailable:refused_by_gate" || res.Sent {
		t.Fatalf("%+v", res)
	}
	// An excluded or unwalked project: never sent, each by its own rule.
	for p, want := range map[string][2]string{"example-secret": {"refused:excluded", "excluded_by_operator"}, "elsewhere": {"refused:tenant_binding", "unavailable:refused_by_gate"}} {
		for _, op := range []string{"gcp.buckets", "gcp.logging_sinks", "gcp.org_policy_pap"} {
			if res := gcpSend(g, op, gcpOrgAsset, map[string]string{"project": p}); res.Decision != want[0] || res.Reason != want[1] || res.Sent {
				t.Fatalf("%s %s: %+v", op, p, res)
			}
		}
	}
	if len(f.apiPaths()) != before {
		t.Fatal(f.apiPaths()[before:])
	}
	buckets := gcpSend(g, "gcp.buckets", gcpOrgAsset, prod)
	if !buckets.OK() {
		t.Fatalf("%+v", buckets)
	}
	// versioning is kept whole: a value of another shape reaches the
	// reader, which leaves it unknown, rather than being read as absent.
	if string(buckets.Response.Body) != `[{"acl":[{"entity":"allUsers"}],"iamConfiguration":{"publicAccessPrevention":"inherited"},"name":"exports","versioning":"x"}]` {
		t.Fatalf("%+v %s", buckets, buckets.Response.Body)
	}
	// A bucket the list returned is admitted; one in another project's
	// name, or one it did not return, is not.
	iam := gcpSend(g, "gcp.bucket_iam", gcpOrgAsset, map[string]string{"project": "example-prod", "bucket": "exports"})
	if !iam.OK() || string(iam.Response.Body) != `{"bindings":[{"members":["allUsers"],"role":"roles/storage.objectViewer"}]}` {
		t.Fatalf("%+v %s", iam, iam.Response.Body)
	}
	// example-dev's own list returned dev-only, not exports: a bucket is
	// admitted only from its own project's list.
	if res := gcpSend(g, "gcp.buckets", gcpOrgAsset, map[string]string{"project": "example-dev"}); !res.OK() || string(res.Response.Body) != `[{"name":"dev-only"}]` {
		t.Fatalf("%+v", res)
	}
	before = len(f.apiPaths())
	for _, tc := range []struct {
		params           map[string]string
		decision, reason string
	}{
		{map[string]string{"project": "example-dev", "bucket": "exports"}, "refused:tenant_binding", "unavailable:refused_by_gate"},
		{map[string]string{"project": "example-prod", "bucket": "other"}, "refused:tenant_binding", "unavailable:refused_by_gate"},
		{map[string]string{"project": "example-prod", "bucket": "Not_A-Bucket"}, "refused:bind", "unavailable:refused_by_gate"},
	} {
		if res := gcpSend(g, "gcp.bucket_iam", gcpOrgAsset, tc.params); res.Decision != tc.decision || res.Reason != tc.reason || res.Sent {
			t.Fatalf("%v: %+v", tc.params, res)
		}
	}
	// A new first page replaces the admitted set.
	second = true
	if res := gcpSend(g, "gcp.buckets", gcpOrgAsset, prod); !res.OK() {
		t.Fatalf("%+v", res)
	}
	if res := gcpSend(g, "gcp.bucket_iam", gcpOrgAsset, map[string]string{"project": "example-prod", "bucket": "exports"}); res.Decision != "refused:tenant_binding" || res.Reason != "unavailable:refused_by_gate" || res.Sent {
		t.Fatalf("%+v", res)
	}
	if got := f.apiPaths()[before:]; len(got) != 1 || !strings.HasPrefix(got[0], "/storage/v1/b?") {
		t.Fatal(got)
	}
	sinks := gcpSend(g, "gcp.logging_sinks", gcpOrgAsset, prod)
	body := string(sinks.Response.Body)
	if !sinks.OK() || !strings.Contains(body, `"name":"_Default"`) || !strings.Contains(body, `LOG_ID(\"stdout\")`) || !strings.Contains(body, "[REDACTED:") {
		t.Fatalf("%+v %s", sinks, body)
	}
	excl := gcpSend(g, "gcp.logging_exclusions", gcpOrgAsset, prod)
	if !excl.OK() || string(excl.Response.Body) != `[{"filter":"LOG_ID(\"x\")","name":"e"}]` {
		t.Fatalf("%+v %s", excl, excl.Response.Body)
	}
	pap := gcpSend(g, "gcp.org_policy_pap", gcpOrgAsset, prod)
	// A rule's condition reaches the reader as {}: its presence, none of
	// its text.
	if !pap.OK() || string(pap.Response.Body) != `{"spec":{"rules":[{"condition":{},"enforce":true}]}}` {
		t.Fatalf("%+v %s", pap, pap.Response.Body)
	}
	seen := w.audit.String() + gcpSeen(buckets) + gcpSeen(iam) + gcpSeen(sinks) + gcpSeen(excl) + gcpSeen(pap)
	for _, s := range []string{gcpCanary, gcpPolicySecret} {
		if strings.Contains(seen, s) {
			t.Fatalf("leaked %.20q", s)
		}
	}
	for _, p := range f.apiPaths() {
		if strings.Contains(p, "example-secret") || strings.Contains(p, "elsewhere") {
			t.Fatalf("sent %s", p)
		}
	}
	if posts := f.postsSent(); len(posts) != 0 {
		t.Fatalf("posted %v", posts)
	}
}
