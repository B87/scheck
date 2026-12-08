package gate

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
)

// Step 5's gate (docs/spec/gcp-collector.md, "The credential check",
// "Credentials"): the second reviewed read-only POST, testIamPermissions,
// with its literal permission list, admitted as a project's policy read
// is; and the quota-project header, sent only for a declared and admitted
// quota_project, never the credential file's own.

func gcpCredentialTestOp() Op {
	return Op{ID: "gcp.credential_test", Provider: "gcp", Method: POST, Post: TestIAMPermissions, URL: gcpCredentialTestURL,
		Subject: "cloud:gcp:{project}", Params: []Param{{Name: "project", Type: GCPProject}}, Level: Observe, Auth: GCPADC,
		Accept: []string{"application/json"}, Keep: []string{"permissions"}, MaxBytes: 1 << 20}
}

func TestGCPCredentialCheckBodyIsTheVersionedList(t *testing.T) {
	want, _ := json.Marshal(map[string][]string{"permissions": credentialPermissions})
	if postClasses[TestIAMPermissions].body != string(want) {
		t.Fatalf("the testIamPermissions body is not the versioned list:\n%s\n%s", postClasses[TestIAMPermissions].body, want)
	}
	if len(credentialPermissions) != 14 || !slices.Equal(CredentialPermissions(), credentialPermissions) {
		t.Fatalf("%d permissions", len(credentialPermissions))
	}
	pc := postClasses[TestIAMPermissions]
	if !slices.Equal(pc.urls, []string{gcpCredentialTestURL}) || pc.auth != GCPADC || !strings.Contains(pc.doc, "testIamPermissions") {
		t.Fatalf("%+v", pc)
	}
}

func TestGCPCredentialCheckPostsTheLiteralList(t *testing.T) {
	w, f := newGCPWorld(t, gcpProjectAsset)
	w.ops = append(w.ops, gcpCredentialTestOp())
	wsAuthorized(t, w)
	f.reply = func(r *http.Request) (int, string) {
		if strings.HasSuffix(r.URL.Path, ":testIamPermissions") {
			return 200, `{"permissions":["storage.objects.get","logging.sinks.update"],"etag":"` + gcpCanary + `"}`
		}
		return 200, gcpProjectBody("example-prod", "111", "")
	}
	g := w.gate()
	// Not before the root is bound.
	if res := gcpSend(g, "gcp.credential_test", gcpProjectAsset, nil); res.Decision != "refused:tenant_binding" {
		t.Fatalf("%+v", res)
	}
	gcpSend(g, "gcp.root_project", gcpProjectAsset, nil)
	// A caller never names a project root's project.
	if res := gcpSend(g, "gcp.credential_test", gcpProjectAsset, map[string]string{"project": "example-prod"}); res.Decision != "refused:tenant_binding" {
		t.Fatalf("%+v", res)
	}
	res := gcpSend(g, "gcp.credential_test", gcpProjectAsset, nil)
	if !res.OK() || res.Response.Status != 200 {
		t.Fatalf("%+v", res)
	}
	want := "/v3/projects/example-prod:testIamPermissions " + postClasses[TestIAMPermissions].body
	if posts := f.postsSent(); len(posts) != 1 || posts[0] != want {
		t.Fatalf("posts %q", posts)
	}
	if string(res.Response.Body) != `{"permissions":["storage.objects.get","logging.sinks.update"]}` || strings.Contains(gcpSeen(res), gcpCanary) {
		t.Fatalf("kept beyond permissions: %s", res.Response.Body)
	}
}

// Under an organization root the check is admitted for a project as its
// policy read is: only once the walk is whole, and only for a project the
// walk returned.
func TestGCPCredentialCheckIsAdmittedFromTheWalk(t *testing.T) {
	w, f := newGCPWorld(t, gcpOrgAsset)
	w.ops = append(w.ops, gcpCredentialTestOp())
	w.scope.excluded = map[string]string{"cloud:gcp:example-secret": "exclude[0]"}
	wsAuthorized(t, w)
	f.reply = func(r *http.Request) (int, string) {
		if strings.HasSuffix(r.URL.Path, ":testIamPermissions") {
			return 200, `{}`
		}
		return gcpOrgReply(r)
	}
	g := w.gate()
	gcpSend(g, "gcp.root_organization", gcpOrgAsset, nil)
	if res := gcpSend(g, "gcp.credential_test", gcpOrgAsset, map[string]string{"project": "example-prod"}); res.Decision != "unavailable:exclusion_unknown" {
		t.Fatalf("before the walk: %+v", res)
	}
	gcpWalk(t, g, "gcp.projects", "organizations/123456789012")
	gcpWalk(t, g, "gcp.folders", "organizations/123456789012")
	gcpWalk(t, g, "gcp.projects", "folders/77")
	gcpWalk(t, g, "gcp.folders", "folders/77")
	for _, tc := range []struct{ project, decision string }{
		{"example-secret", "refused:excluded"},
		{"foreign-project", "refused:tenant_binding"},
	} {
		if res := gcpSend(g, "gcp.credential_test", gcpOrgAsset, map[string]string{"project": tc.project}); res.Decision != tc.decision {
			t.Fatalf("%s: %+v", tc.project, res)
		}
	}
	if len(f.postsSent()) != 0 {
		t.Fatalf("a refused check was sent: %q", f.postsSent())
	}
	if res := gcpSend(g, "gcp.credential_test", gcpOrgAsset, map[string]string{"project": "example-team"}); !res.OK() || string(res.Response.Body) != `{}` {
		t.Fatalf("%+v", res)
	}
}

// A refused credential check names what it lacks, never the op's id: it is
// unknown, not "nothing held".
func TestGCPCredentialCheckRefusalIsNamed(t *testing.T) {
	w, f := newGCPWorld(t, gcpProjectAsset)
	w.ops = append(w.ops, gcpCredentialTestOp())
	wsAuthorized(t, w)
	f.reply = func(r *http.Request) (int, string) {
		if strings.HasSuffix(r.URL.Path, ":testIamPermissions") {
			return 403, `{"error":{"code":403,"status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"IAM_PERMISSION_DENIED"}]}}`
		}
		return 200, gcpProjectBody("example-prod", "111", "")
	}
	g := w.gate()
	gcpSend(g, "gcp.root_project", gcpProjectAsset, nil)
	res := gcpSend(g, "gcp.credential_test", gcpProjectAsset, nil)
	if res.Reason != "insufficient_permission:resourcemanager.projects.get" || !strings.Contains(res.Detail, "Browser") {
		t.Fatalf("%+v", res)
	}
}

func TestGCPCredentialCheckOpInvariants(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(op Op) Op
		want string
	}{
		{"keeps more than permissions", func(op Op) Op { op.Keep = []string{"permissions", "etag"}; return op }, "keeps only permissions"},
		{"sent to the organization", func(op Op) Op {
			op.URL = "https://cloudresourcemanager.googleapis.com/v3/organizations/{organization}:testIamPermissions"
			op.Subject, op.Params = "cloud:gcp:organizations/{organization}", []Param{{Name: "organization", Type: GCPOrganization}}
			return op
		}, "compiled URLs"},
		{"under the other class", func(op Op) Op { op.Post = GetIAMPolicy; return op }, "compiled URLs"},
		{"a GET", func(op Op) Op { op.Method = GET; return op }, "only a POST names"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewRegistry(append(gcpTestOps(), tc.edit(gcpCredentialTestOp()))...)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
	if _, err := NewRegistry(append(gcpTestOps(), gcpCredentialTestOp())...); err != nil {
		t.Fatal(err)
	}
}

// The credential file's quota_project_id ("foreign-quota", in
// gcpServiceAccount's file) is never sent; with no quota_project declared
// no request carries the header at all.
func TestGCPQuotaHeaderNeverFromTheCredentialFile(t *testing.T) {
	w, f := newGCPWorld(t, gcpProjectAsset)
	gcpServiceAccount(t, w)
	f.reply = func(*http.Request) (int, string) { return 200, gcpProjectBody("example-prod", "111", "") }
	g := w.gate()
	if res := gcpSend(g, "gcp.root_project", gcpProjectAsset, nil); !res.OK() {
		t.Fatalf("%+v", res)
	}
	if res := gcpSend(g, "gcp.test_detail", gcpProjectAsset, nil); !res.OK() {
		t.Fatalf("%+v", res)
	}
	for _, q := range f.quotas {
		if q != "" {
			t.Fatalf("a quota header was sent: %q", f.quotas)
		}
	}
	if f.tokenQuota || strings.Contains(w.audit.String(), "foreign-quota") || strings.Contains(w.audit.String(), "quota_project") {
		t.Fatal("the credential file's quota project reached a request or the audit")
	}
}

// A declared quota_project on a project root is the root itself: every read
// carries it, the token exchange never does, and the audit records it.
func TestGCPQuotaHeaderFromTheDeclaredProject(t *testing.T) {
	w, f := newGCPWorld(t, gcpProjectAsset)
	gcpServiceAccount(t, w)
	w.quota = map[string]string{gcpProjectAsset: "example-prod"}
	f.quota = "example-prod"
	f.reply = func(*http.Request) (int, string) { return 200, gcpProjectBody("example-prod", "111", "") }
	g := w.gate()
	for _, op := range []string{"gcp.root_project", "gcp.test_detail"} {
		if res := gcpSend(g, op, gcpProjectAsset, nil); !res.OK() {
			t.Fatalf("%s: %+v", op, res)
		}
	}
	if !slices.Equal(f.quotas, []string{"example-prod", "example-prod"}) || f.tokenQuota {
		t.Fatalf("quota headers %q, token %v", f.quotas, f.tokenQuota)
	}
	if !strings.Contains(w.audit.String(), `"quota_project":"example-prod"`) || strings.Contains(w.audit.String(), "foreign-quota") {
		t.Fatal("the audit does not record the declared quota project, or records the file's")
	}
	// A value that is not the project root's own project is never sent.
	w2, f2 := newGCPWorld(t, gcpProjectAsset)
	gcpServiceAccount(t, w2)
	w2.quota = map[string]string{gcpProjectAsset: "example-other"}
	f2.reply = f.reply
	g2 := w2.gate()
	gcpSend(g2, "gcp.root_project", gcpProjectAsset, nil)
	gcpSend(g2, "gcp.test_detail", gcpProjectAsset, nil)
	if slices.ContainsFunc(f2.quotas, func(q string) bool { return q != "" }) {
		t.Fatalf("a quota project outside the root was sent: %q", f2.quotas)
	}
}

// Under an organization root the quota project is attached only once the
// walk returned it: the bind and the walk's pages before that go without
// it, the walk's later pages carry it, and an excluded or foreign project
// is never sent.
func TestGCPQuotaHeaderUnderAnOrganizationWaitsForTheWalk(t *testing.T) {
	for _, tc := range []struct {
		declared, want string
	}{
		{"example-team", "example-team"},
		{"example-secret", ""}, // excluded: dropped from the walk
		{"foreign-project", ""},
	} {
		t.Run(tc.declared, func(t *testing.T) {
			w, f := newGCPWorld(t, gcpOrgAsset)
			w.scope.excluded = map[string]string{"cloud:gcp:example-secret": "exclude[0]"}
			gcpServiceAccount(t, w)
			w.quota = map[string]string{gcpOrgAsset: tc.declared}
			f.reply = gcpOrgReply
			g := w.gate()
			gcpSend(g, "gcp.root_organization", gcpOrgAsset, nil)
			gcpWalk(t, g, "gcp.projects", "organizations/123456789012")
			gcpWalk(t, g, "gcp.folders", "organizations/123456789012")
			gcpWalk(t, g, "gcp.projects", "folders/77")
			// Until the walk returned the project, nothing carries it; a
			// walk page after that does.
			if slices.ContainsFunc(f.quotas, func(q string) bool { return q != "" }) {
				t.Fatalf("the bind or the walk carried a quota header: %q", f.quotas)
			}
			f.mu.Lock()
			f.quota = tc.want
			f.mu.Unlock()
			gcpWalk(t, g, "gcp.folders", "folders/77")
			walked := len(f.quotas) - 1
			if res := gcpSend(g, "gcp.test_detail", gcpOrgAsset, map[string]string{"project": "example-prod"}); !res.OK() {
				t.Fatalf("%+v", res)
			}
			if got := f.quotas[walked:]; !slices.Equal(got, []string{tc.want, tc.want}) {
				t.Fatalf("quota headers after the walk %q, want %q", got, tc.want)
			}
			if f.tokenQuota {
				t.Fatal("the token exchange carried a quota header")
			}
			if tc.want == "" && strings.Contains(w.audit.String(), fmt.Sprintf("%q", tc.declared)) {
				t.Fatalf("the audit names %s", tc.declared)
			}
		})
	}
}
