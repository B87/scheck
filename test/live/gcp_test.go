//go:build live

package live

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/b87/scheck/internal/collector/gcp"
	"github.com/b87/scheck/internal/engagement"
	"github.com/b87/scheck/internal/engagement/gate"
	"github.com/b87/scheck/internal/finding"
	"github.com/b87/scheck/internal/policy"
)

// The GCP collector against a real project (docs/spec/gcp-collector.md,
// "Verification"): every request goes through the gate with the collector's
// own declared ops, as `scheck run` sends them, so the test reads only what
// a run reads and writes nothing. It needs SCHECK_LIVE=1, a credential in
// GOOGLE_APPLICATION_CREDENTIALS (or the gcloud ADC file) holding Security
// Reviewer and Browser on the project, and:
//
//	SCHECK_LIVE_GCP_PROJECT       the project id read as a project root
//	SCHECK_LIVE_GCP_ORGANIZATION  optional: an organization number, whose bind is read
//	SCHECK_LIVE_GCP_PLAIN_BUCKET  optional: a bucket in the project with versioning and retention never set
//	SCHECK_LIVE_GCP_QUOTA         optional: set to the project id to send it as quota_project
//
// Without them it skips. The pins it cannot check read-only, or without a
// second credential, are logged as not asserted.

func needGCP(t *testing.T) string {
	t.Helper()
	if os.Getenv("SCHECK_LIVE") != "1" {
		t.Skip("SCHECK_LIVE=1 not set")
	}
	p := os.Getenv("SCHECK_LIVE_GCP_PROJECT")
	if p == "" {
		t.Skip("SCHECK_LIVE_GCP_PROJECT not set")
	}
	return p
}

// liveGate is the engagement's gate for a file naming the project (and the
// organization, when set) as cloud roots.
func liveGate(t *testing.T, project, org, quota string) (*gate.Gate, *bytes.Buffer) {
	t.Helper()
	raw := "schema: 1\nengagement:\n  name: live-gcp\n  timezone: UTC\n  trigger: routine\nroots:\n  - cloud: gcp:" + project + "\n"
	if org != "" {
		raw += "  - cloud: gcp:organizations/" + org + "\n"
	}
	if quota != "" {
		raw += "assets:\n  prod:\n    cloud: gcp:" + project + "\n    quota_project: " + quota + "\n"
	}
	res, err := engagement.Parse("live.yaml", []byte(raw), engagement.Options{KnownFinding: finding.Known,
		FindingSubject: func(id string) string { return string(finding.SubjectOf(id)) }})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := gate.NewRegistry(gcp.Ops...)
	if err != nil {
		t.Fatal(err)
	}
	var audit bytes.Buffer
	cfg := gate.Config{Registry: reg, Scope: res.GateScope(time.Now()), Audit: policy.NewAudit(&audit), Version: "live", Session: 1}
	if quota != "" {
		cfg.QuotaProjects = map[string]string{"cloud:gcp:" + project: quota}
	}
	g, err := gate.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return g, &audit
}

func TestLiveGCPProject(t *testing.T) {
	project := needGCP(t)
	asset := "cloud:gcp:" + project
	g, audit := liveGate(t, project, "", os.Getenv("SCHECK_LIVE_GCP_QUOTA"))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	ev := gcp.CollectInventory(ctx, g, gcp.Target{Asset: asset, Stage: "recon"})
	if !ev.Binding.Bound() {
		t.Fatalf("the project root was not bound: %+v", ev.Binding.Read)
	}
	t.Logf("bound as %s; credential %s; scopes known %v %v", ev.Binding.Who(), ev.Binding.Credential, ev.Binding.ScopesKnown, ev.Binding.Scopes)

	// The credential check: Google accepts all 14 permissions in one call
	// and answers in a shape scheck recognizes.
	sel := gcp.Select(ev, asset, gcp.Context{})
	ev = gcp.CheckCredential(ctx, g, gcp.Target{Asset: asset, Stage: "recon"}, ev, sel)
	if len(ev.Credential.Projects) != 1 {
		t.Fatalf("credential check: %+v", ev.Credential)
	}
	cr := ev.Credential.Projects[0]
	if cr.Read.Status != 200 || cr.Outcome == gcp.CredentialUnknown {
		t.Fatalf("testIamPermissions with the 14 permissions was not answered in a recognized shape: %+v", cr)
	}
	t.Logf("credential check: %s, held %v", cr.Outcome, cr.Held)
	t.Logf("note: %s", gcp.CredentialNote(ev, asset).Detail)

	ev = gcp.CollectProjects(ctx, g, gcp.Target{Asset: asset, Stage: "check"}, ev, sel)
	// Security Reviewer and Browser grant every read but the optional
	// organization policy one; a service not enabled is the project's own,
	// never the quota project's.
	for _, r := range ev.Reads() {
		switch {
		case strings.HasPrefix(r.Reason, "insufficient_permission:") && r.Op != gcp.OpOrgPolicyPAP:
			t.Errorf("%s: %s (%s): Security Reviewer and Browser do not grant it", r.Op, r.Reason, r.Detail)
		case r.Reason == "unavailable:quota_project":
			if ev.Binding.Credential == "service_account" {
				t.Errorf("%s: a service account's read was refused for its quota project: %s", r.Op, r.Detail)
			} else {
				t.Logf("NOT ASSERTED (user credential): %s needs a quota project: %s", r.Op, r.Detail)
			}
		case r.Reason == "unavailable:forbidden_unrecognized":
			t.Errorf("%s: a 403 without a recognized ErrorInfo reason", r.Op)
		case r.Reason != "":
			t.Logf("%s: %s %s", r.Op, r.Reason, r.Detail)
		}
	}
	quota := os.Getenv("SCHECK_LIVE_GCP_QUOTA")
	if quota != "" && !strings.Contains(audit.String(), `"quota_project":"`+quota+`"`) {
		t.Error("the declared quota project is not in the audit log")
	}
	if quota == "" && strings.Contains(audit.String(), `"quota_project"`) {
		t.Error("a quota project was sent though none was declared")
	}

	// Fields Google leaves out when false: an explicit "disabled": false on a
	// service account, a key, a sink or an exclusion would show the
	// recognized-absence table rests on nothing (docs/spec/gcp-collector.md,
	// "Reads and projections").
	send := func(op string, params map[string]string) gate.Result {
		res := g.Send(ctx, gate.Request{Op: op, Asset: asset, Params: params, Stage: "check"})
		if !res.OK() || res.Response == nil || res.Response.Status != 200 {
			t.Fatalf("%s: %+v", op, res)
		}
		return res
	}
	var items []map[string]any
	var defaultExclusions, projectExclusions []string
	for _, op := range []string{gcp.OpServiceAccounts, gcp.OpLoggingSinks, gcp.OpLoggingExclusions} {
		res := send(op, nil)
		items = nil
		if err := json.Unmarshal(res.Response.Body, &items); err != nil {
			t.Fatalf("%s: %v", op, err)
		}
		for _, it := range items {
			if v, ok := it["disabled"]; ok && v == false {
				t.Errorf("%s: Google wrote disabled: false (%v)", op, it["name"])
			}
		}
		switch op {
		case gcp.OpServiceAccounts:
			for _, it := range items {
				email, _ := it["email"].(string)
				if email == "" {
					continue
				}
				keys := send(gcp.OpServiceAccountKeys, map[string]string{"service_account": email})
				if strings.Contains(string(keys.Response.Body), `"disabled":false`) {
					t.Errorf("%s: a key carries disabled: false", email)
				}
			}
		case gcp.OpLoggingSinks:
			for _, it := range items {
				if it["name"] != "_Default" {
					continue
				}
				xs, _ := it["exclusions"].([]any)
				for _, x := range xs {
					if m, ok := x.(map[string]any); ok {
						name, _ := m["name"].(string)
						defaultExclusions = append(defaultExclusions, name)
					}
				}
			}
		case gcp.OpLoggingExclusions:
			for _, it := range items {
				name, _ := it["name"].(string)
				projectExclusions = append(projectExclusions, name)
			}
		}
	}
	// Whether projects/{p}/exclusions adds anything beyond the _Default
	// sink's own exclusions: logged, since a project may hold either.
	for _, x := range projectExclusions {
		t.Logf("project exclusion %q; on the _Default sink too: %v", x, slices.Contains(defaultExclusions, x))
	}

	// A bucket with versioning and retention never set: Google leaves both
	// out, which the collector reads as off and none.
	if plain := os.Getenv("SCHECK_LIVE_GCP_PLAIN_BUCKET"); plain != "" {
		var found bool
		for _, p := range ev.Check.Projects {
			for _, b := range p.Buckets.Items {
				if b.Name == plain {
					found = true
				}
			}
		}
		if !found {
			t.Fatalf("the bucket list does not hold %s", plain)
		}
		res := send(gcp.OpBuckets, nil)
		var buckets []map[string]any
		_ = json.Unmarshal(res.Response.Body, &buckets)
		i := slices.IndexFunc(buckets, func(b map[string]any) bool { return b["name"] == plain })
		if i < 0 {
			t.Fatalf("%s is not on the first page", plain)
		}
		for _, field := range []string{"versioning", "retentionPolicy"} {
			if v, ok := buckets[i][field]; ok {
				t.Errorf("%s: Google wrote %s: %v for a bucket that never set it", plain, field, v)
			}
		}
	}
	for _, pin := range []string{
		"the read-only scope cloud-platform.read-only per API (needs a second token)",
		"page-size maxima, aggregated list keys, the empty-scope warning and the unreachables shape",
		"whether projection=full needs storage.buckets.get and whether objectRetention exists",
		"whether a 403 without ErrorInfo occurs and whether rate-limit headers exist",
		"deny policies and conditional bindings in testIamPermissions",
		"what an effective organization policy with no rules means",
	} {
		t.Logf("NOT ASSERTED: %s", pin)
	}
}

// The organization's bind needs only Browser (resourcemanager.organizations.get
// is assumed in it).
func TestLiveGCPOrganizationBind(t *testing.T) {
	project := needGCP(t)
	org := os.Getenv("SCHECK_LIVE_GCP_ORGANIZATION")
	if org == "" {
		t.Skip("SCHECK_LIVE_GCP_ORGANIZATION not set")
	}
	g, _ := liveGate(t, project, org, "")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	b := gcp.Bind(ctx, g, gcp.Target{Asset: "cloud:gcp:organizations/" + org, Stage: "recon"})
	if !b.Bound() {
		t.Fatalf("the organization was not bound with Browser: %+v", b.Read)
	}
	t.Logf("organization %s bound; state %s", b.Organization, b.State)
	// Under an organization root the bind, and the walk until it returns
	// the declared quota project, carry no quota header: logged, not
	// asserted.
	t.Log("NOT ASSERTED: whether Resource Manager needs a quota project for a user credential's organization bind and walk")
}
