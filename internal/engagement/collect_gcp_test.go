package engagement

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/b87/scheck/internal/engagement/gate"
	ereport "github.com/b87/scheck/internal/engagement/report"
)

// Recon of GCP roots end to end, through the real gate in front of a fake
// Google (docs/spec/gcp-collector.md, "Verification").

const (
	gcpRefreshSeed = "seed-gcp-refresh-0123456789"
	gcpSecretSeed  = "seed-gcp-client-secret-0123456789"
	gcpAccessSeed  = "seed-gcp-access-token-0123456789"
	gcpDropCanary  = "CANARY-dropped-label-0123456789"
	gcpKeptSeed    = "SEEDKEPT0123456789"
)

type fakeGoogle struct {
	// key, when set, is the credential file: a service account's.
	key   string
	mu    sync.Mutex
	paths []string
	// quotas are the X-Goog-User-Project headers sent, "" when absent.
	quotas []string
	reply  func(*http.Request) (int, string)
}

func (f *fakeGoogle) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.paths...)
}

// gcpRun runs raw through the report with a gate whose network is a fake
// Google: one TLS server for the token endpoint and Resource Manager.
func gcpRun(t *testing.T, raw string, f *fakeGoogle) (*Outcome, *RunDir) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"oauth2.googleapis.com", "cloudresourcemanager.googleapis.com", "iam.googleapis.com", "compute.googleapis.com", "sqladmin.googleapis.com",
		"storage.googleapis.com", "logging.googleapis.com", "orgpolicy.googleapis.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Host == "oauth2.googleapis.com" {
			_ = r.ParseForm()
			jwt := r.PostForm.Get("grant_type") == "urn:ietf:params:oauth:grant-type:jwt-bearer" && f.key != ""
			if !jwt && (r.PostForm.Get("refresh_token") != gcpRefreshSeed || r.PostForm.Get("scope") != "https://www.googleapis.com/auth/cloud-platform") {
				w.WriteHeader(400)
				_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
				return
			}
			_, _ = w.Write([]byte(`{"access_token":"` + gcpAccessSeed + `","token_type":"Bearer","expires_in":3600}`))
			return
		}
		f.mu.Lock()
		f.paths = append(f.paths, r.URL.Path+"?"+r.URL.RawQuery)
		f.quotas = append(f.quotas, r.Header.Get("X-Goog-User-Project"))
		f.mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer "+gcpAccessSeed {
			w.WriteHeader(401)
			_, _ = w.Write([]byte(`{}`))
			return
		}
		status, body := f.reply(r)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	adc := filepath.Join(t.TempDir(), "adc.json")
	cred := `{"type":"authorized_user","client_id":"client.apps.googleusercontent.com","client_secret":"` + gcpSecretSeed + `","refresh_token":"` + gcpRefreshSeed + `"}`
	if f.key != "" {
		cred = f.key
	}
	if err := os.WriteFile(adc, []byte(cred), 0o600); err != nil {
		t.Fatal(err)
	}
	newGate := func(cfg gate.Config) (*gate.Gate, error) {
		cfg.Getenv = func(k string) string {
			if k == "GOOGLE_APPLICATION_CREDENTIALS" {
				return adc
			}
			return ""
		}
		cfg.Net = &gate.Net{RootCAs: roots, Nameserver: netip.MustParseAddr("192.0.2.53"),
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, srv.Listener.Addr().String())
			},
			Sleep: func(ctx context.Context, _ time.Duration) error { return ctx.Err() },
			Exchange: func(_ context.Context, _ string, q []byte, _ bool) ([]byte, error) {
				out := append([]byte(nil), q...)
				binary.BigEndian.PutUint16(out[2:4], 0x8180)
				if binary.BigEndian.Uint16(q[len(q)-4:len(q)-2]) == 1 {
					binary.BigEndian.PutUint16(out[6:8], 1)
					out = append(out, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 51, 100, 12)
				}
				return out, nil
			}}
		return gate.New(cfg)
	}
	res, err := Parse("engagement.yaml", []byte(raw), testOpts)
	if err != nil {
		t.Fatal(err)
	}
	dir := tempRunDir(t)
	out, err := Run(context.Background(), res, RunOptions{Raw: []byte(raw), Dir: dir, NewGate: newGate, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	return out, dir
}

// gcpAbsent asserts a value is nowhere in the run directory or the report.
func gcpAbsent(t *testing.T, out *Outcome, dir *RunDir, values ...string) {
	t.Helper()
	var all strings.Builder
	_ = filepath.WalkDir(dir.Path, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			b, _ := os.ReadFile(p)
			all.Write(b)
		}
		return nil
	})
	var text strings.Builder
	if err := ereport.WriteText(&text, out.Report, ereport.Options{Verbose: 1}); err != nil {
		t.Fatal(err)
	}
	for _, v := range values {
		if strings.Contains(all.String(), v) || strings.Contains(text.String(), v) {
			t.Errorf("%.24s reached the run directory or the report", v)
		}
	}
}

func gcpRow(t *testing.T, out *Outcome, area string) ereport.Row {
	t.Helper()
	for _, r := range out.Report.Coverage {
		if r.Area == area {
			return r
		}
	}
	t.Fatalf("no %s row", area)
	return ereport.Row{}
}

const gcpProjectFile = `schema: 1
engagement:
  name: acme
  timezone: Europe/Madrid
  trigger: routine
roots:
  - cloud: gcp:example-prod
`

func TestReconBindsAGCPProjectRoot(t *testing.T) {
	f := &fakeGoogle{reply: func(r *http.Request) (int, string) {
		if r.URL.Path == "/v3/projects/example-prod" {
			return 200, `{"name":"projects/111","projectId":"example-prod","state":"ACTIVE","labels":{"team":"` + gcpDropCanary + `"}}`
		}
		return 404, `{}`
	}}
	out, dir := gcpRun(t, gcpProjectFile, f)
	if got := strings.Join(f.seen(), " "); got != "/v3/projects/example-prod? /v3/projects/example-prod:testIamPermissions? /v3/projects/example-prod:getIamPolicy? /v1/projects/example-prod/serviceAccounts?pageSize=100"+
		" /storage/v1/b?maxResults=100&project=example-prod&projection=full"+
		" /compute/v1/projects/example-prod/global/firewalls?maxResults=500 /compute/v1/projects/example-prod/aggregated/instances?maxResults=100&returnPartialSuccess=true"+
		" /compute/v1/projects/example-prod/aggregated/forwardingRules?maxResults=500&returnPartialSuccess=true /v1/projects/example-prod/instances?"+
		" /v2/projects/example-prod/sinks? /v2/projects/example-prod/exclusions?" {
		t.Fatalf("sent %v", got)
	}
	a := out.Report.Assets[0]
	// The project has no parent: gcp.project_without_organization fires
	// from the bind alone; the policy and account reads Google refused
	// leave the rest undecided.
	if a.Collector == nil || *a.Collector != "gcp" || out.ExitCode() != 1 {
		t.Fatalf("%+v exit %d", a, out.ExitCode())
	}
	if len(out.Report.Findings) != 1 || out.Report.Findings[0].ID != "gcp.project_without_organization" {
		t.Fatalf("%+v", out.Report.Findings)
	}
	if row := gcpRow(t, out, "cloud"); row.Mark != "not_assessed" {
		t.Fatalf("%+v", row)
	}
	// The audit log reads Google refused: not assessed with their reasons,
	// never "no rule".
	if row := gcpRow(t, out, "logging"); row.Mark != "not_assessed" || row.Population == nil || row.Population.Read != 1 || row.Reasons[0].Reason == "no_rule" ||
		!slices.ContainsFunc(row.Reasons, func(r ereport.ReasonDetail) bool { return r.Reason == "insufficient_permission:logging.sinks.list" }) {
		t.Fatalf("logging: %+v", row)
	}
	// The Cloud SQL list Google did not answer: the backups group is not
	// assessed with that read's reason, never "no rule".
	if row := gcpRow(t, out, "data"); row.Mark != "not_assessed" || len(row.SubItems) != 1 || row.SubItems[0].Mark != "not_assessed" || row.Reasons[0].Reason == "no_rule" {
		t.Fatalf("data: %+v", row)
	}
	gcpAbsent(t, out, dir, gcpRefreshSeed, gcpSecretSeed, gcpAccessSeed, gcpDropCanary, "[REDACTED")
}

// A value an operator's redact_extra names, in a kept field: the bind is
// refused as not naming the declared root, nothing of the answer is kept,
// and the redaction is counted.
func TestAGCPSeededSecretIsRedactedAndNeverKept(t *testing.T) {
	f := &fakeGoogle{reply: func(r *http.Request) (int, string) {
		return 200, `{"name":"projects/111","projectId":"example-prod","state":"ACTIVE","parent":"organizations/` + gcpKeptSeed + `"}`
	}}
	out, dir := gcpRun(t, gcpProjectFile+"redact_extra:\n  - \"SEEDKEPT[0-9]+\"\n", f)
	a := out.Report.Assets[0]
	if a.Status != StatusNotCollected || a.Reason != "unavailable:tenant_binding" || out.ExitCode() != 2 {
		t.Fatalf("%+v exit %d", a, out.ExitCode())
	}
	if out.Report.Redaction.Operator.Matches == 0 {
		t.Fatal("the redaction was not counted")
	}
	gcpAbsent(t, out, dir, gcpKeptSeed, gcpRefreshSeed, gcpSecretSeed, gcpAccessSeed)
	if row := gcpRow(t, out, "cloud"); row.Reasons[0].Reason != "unavailable:tenant_binding" {
		t.Fatalf("%+v", row)
	}
}

const gcpOrgFile = `schema: 1
engagement:
  name: acme
  timezone: Europe/Madrid
  trigger: routine
roots:
  - cloud: gcp:organizations/123456789012
assets:
  prod:
    cloud: gcp:example-prod
  gone:
    cloud: gcp:example-gone
exclude:
  - cloud: gcp:example-secret
`

func TestReconWalksAGCPOrganization(t *testing.T) {
	f := &fakeGoogle{reply: func(r *http.Request) (int, string) {
		q := r.URL.Query()
		switch r.URL.Path + " " + q.Get("parent") + " " + q.Get("pageToken") {
		case "/v3/organizations/123456789012  ":
			return 200, `{"name":"organizations/123456789012","state":"ACTIVE","displayName":"` + gcpDropCanary + `"}`
		case "/v3/projects organizations/123456789012 ":
			return 200, `{"projects":[{"name":"projects/1","projectId":"example-prod","parent":"organizations/123456789012","state":"ACTIVE"},{"name":"projects/2","projectId":"example-secret","parent":"organizations/123456789012","state":"ACTIVE"}],"nextPageToken":"p2"}`
		case "/v3/projects organizations/123456789012 p2":
			return 200, `{"nextPageToken":"p3"}`
		case "/v3/projects organizations/123456789012 p3":
			return 200, `{"projects":[{"name":"projects/3","projectId":"example-dev","parent":"organizations/123456789012","state":"ACTIVE","labels":{"x":"` + gcpDropCanary + `"}}]}`
		case "/v3/folders organizations/123456789012 ":
			return 200, `{"folders":[{"name":"folders/7","parent":"organizations/123456789012","state":"ACTIVE"}]}`
		case "/v3/projects folders/7 ":
			return 200, `{"projects":[{"name":"projects/4","projectId":"example-team","parent":"folders/7","state":"ACTIVE"}]}`
		case "/v3/folders folders/7 ":
			return 200, `{}`
		}
		return 404, `{}`
	}}
	out, dir := gcpRun(t, gcpOrgFile, f)
	// The walk's seven reads and the credential check of each of the
	// three projects, then Check: the organization's and the folder's
	// policies, and each project's policy, account list, bucket list, four
	// network and database lists and two logging lists.
	if got := f.seen(); len(got) != 39 {
		t.Fatalf("sent %v", got)
	}
	for _, p := range f.seen() {
		if strings.Contains(p, "example-secret") {
			t.Fatal("contacted the excluded project")
		}
	}
	status := map[string]string{}
	for _, a := range out.Report.Assets {
		status[a.Name] = a.Status
		if a.Reason != "" {
			status[a.Name] += " " + a.Reason
		}
	}
	if status["prod"] != StatusCollected || status["gone"] != StatusNotCollected+" unavailable:not_in_organization" || out.ExitCode() != 2 {
		t.Fatalf("%v exit %d", status, out.ExitCode())
	}
	if len(out.Incomplete) != 1 || out.Incomplete[0].Reason != "unavailable:not_in_organization" {
		t.Fatalf("%+v", out.Incomplete)
	}
	row := gcpRow(t, out, "cloud")
	if row.Population == nil || row.Population.InScope != 3 || row.Population.Read != 2 {
		t.Fatalf("%+v", row)
	}
	var notes []string
	for _, n := range out.Report.Notes {
		notes = append(notes, n.Detail)
	}
	if !strings.Contains(strings.Join(notes, "\n"), "projects 3; folders 1; excluded by your exclude entries 1") {
		t.Fatal(notes)
	}
	recon, _ := os.ReadFile(dir.File("recon.json"))
	if !strings.Contains(string(recon), `"project_id": "example-team"`) && !strings.Contains(string(recon), `"project_id":"example-team"`) {
		t.Fatal("recon.json lacks the walk")
	}
	gcpAbsent(t, out, dir, gcpDropCanary, gcpRefreshSeed, gcpSecretSeed, gcpAccessSeed)
	// The excluded project is named only where the operator's own file
	// names it: never in what was read, sent or audited.
	for _, name := range []string{"recon.json", "audit.jsonl", "evidence"} {
		_ = filepath.WalkDir(dir.File(name), func(p string, d fs.DirEntry, err error) error {
			if b, _ := os.ReadFile(p); err == nil && !d.IsDir() && strings.Contains(string(b), "example-secret") {
				t.Errorf("%s names the excluded project", p)
			}
			return nil
		})
	}
}

// redact_extra naming the service account's email: it reaches neither the
// run directory nor the report, and the redaction is counted.
func TestAGCPServiceAccountEmailIsRedacted(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	raw, _ := json.Marshal(map[string]string{"type": "service_account", "client_email": "scheck@example-sec.iam.gserviceaccount.com", "private_key_id": "kid1",
		"private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))})
	f := &fakeGoogle{key: string(raw), reply: func(*http.Request) (int, string) {
		return 200, `{"name":"projects/111","projectId":"example-prod","state":"ACTIVE"}`
	}}
	out, dir := gcpRun(t, gcpProjectFile+"redact_extra:\n  - \"example-sec\"\n", f)
	if a := out.Report.Assets[0]; a.Status != StatusCollected {
		t.Fatalf("%+v", a)
	}
	if out.Report.Redaction.Operator.Matches == 0 {
		t.Fatal("the redaction was not counted")
	}
	gcpAbsent(t, out, dir, "example-sec", "PRIVATE KEY")
	// The address is dropped, never the credential's kind.
	rep, err := json.Marshal(out.Report)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rep), "a service account (its address redacted)") || strings.Contains(string(rep), "a user credential") {
		t.Fatalf("the redacted service account is not worded as one: %s", rep)
	}
}

// Step 5 end to end: the credential check in Recon gives the unranked
// warning in the report's header, the declared quota project is the only
// X-Goog-User-Project sent, and access.admins by cloud root with a google
// address decides identity.unexpected_admin.
func TestGCPStep5Declarations(t *testing.T) {
	f := &fakeGoogle{reply: func(r *http.Request) (int, string) {
		switch {
		case r.URL.Path == "/v3/projects/example-prod":
			return 200, `{"name":"projects/111","projectId":"example-prod","state":"ACTIVE","parent":"organizations/1"}`
		case strings.HasSuffix(r.URL.Path, ":testIamPermissions"):
			return 200, `{"permissions":["storage.objects.get","resourcemanager.projects.setIamPolicy"]}`
		case strings.HasSuffix(r.URL.Path, ":getIamPolicy"):
			return 200, `{"bindings":[{"role":"roles/owner","members":["user:dani@example.com","user:bob.dev@gmail.com"]}]}`
		}
		return 404, `{}`
	}}
	file := gcpProjectFile + `assets:
  prod:
    cloud: gcp:example-prod
    quota_project: example-prod
people:
  dani: {kind: employee, workspace: [dani@example.com]}
  bob: {kind: contractor, google: [bob.dev@gmail.com]}
access:
  admins:
    prod: [dani]
`
	out, dir := gcpRun(t, file, f)
	for i, q := range f.quotas {
		if q != "example-prod" {
			t.Fatalf("request %s carried quota %q", f.paths[i], q)
		}
	}
	var warning string
	for _, n := range out.Report.Notes {
		if n.Kind == "gcp_credential_warning" {
			warning = n.Detail
		}
		if n.Kind == "gcp_credential" {
			t.Fatalf("both credential notes: %s", n.Detail)
		}
	}
	if !strings.Contains(warning, "example-prod: resourcemanager.projects.setIamPolicy, storage.objects.get") || !strings.Contains(warning, "In example-prod this credential can read the data in buckets or secrets; scheck did not") {
		t.Fatal(warning)
	}
	var text strings.Builder
	if err := ereport.WriteText(&text, out.Report, ereport.Options{Width: 200}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text.String(), "Warning        cloud:gcp:example-prod: Google Cloud assessment credential") {
		t.Fatal(text.String())
	}
	for _, f := range out.Report.Findings {
		if f.ID == "gcp.credential_warning" || f.ID == "gcp_credential_warning" {
			t.Fatal("the credential note became a finding")
		}
	}
	unexpected := map[string]bool{}
	for _, f := range out.Report.Findings {
		if f.ID == "identity.unexpected_admin" {
			unexpected[f.Subject.Key] = true
		}
	}
	if !unexpected["bob.dev@gmail.com"] || unexpected["dani@example.com"] {
		t.Fatalf("unexpected admins %v", unexpected)
	}
	b, _ := os.ReadFile(filepath.Join(dir.Path, "audit.jsonl"))
	if !strings.Contains(string(b), `"quota_project":"example-prod"`) {
		t.Fatal("the audit log does not record the quota project")
	}
}
