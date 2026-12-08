package gcp

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/b87/scheck/internal/engagement/gate"
)

func TestSurfaceIsTheDeclaredReads(t *testing.T) {
	if _, err := gate.NewRegistry(Ops...); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, op := range Ops {
		ids = append(ids, op.ID)
		if op.Auth != gate.GCPADC || op.Provider != "gcp" {
			t.Fatalf("%s is not a GCP read", op.ID)
		}
		rm := strings.HasPrefix(op.URL, "https://cloudresourcemanager.googleapis.com/v3/")
		iam := strings.HasPrefix(op.URL, "https://iam.googleapis.com/v1/projects/{project}/serviceAccounts")
		compute := strings.HasPrefix(op.URL, "https://compute.googleapis.com/compute/v1/projects/{project}/")
		sql := strings.HasPrefix(op.URL, "https://sqladmin.googleapis.com/v1/projects/{project}/instances?")
		storage := strings.HasPrefix(op.URL, "https://storage.googleapis.com/storage/v1/b?project={project}&") || strings.HasPrefix(op.URL, "https://storage.googleapis.com/storage/v1/b/{bucket}/iam?")
		logging := strings.HasPrefix(op.URL, "https://logging.googleapis.com/v2/projects/{project}/")
		orgpolicy := op.URL == "https://orgpolicy.googleapis.com/v2/projects/{project}/policies/storage.publicAccessPrevention:getEffectivePolicy"
		switch {
		case op.Method == gate.GET && op.Post == "" && (rm || iam || compute || sql || storage || logging || orgpolicy):
		case op.Method == gate.POST && op.Post == gate.GetIAMPolicy && rm && strings.HasSuffix(op.URL, ":getIamPolicy"):
		case op.Method == gate.POST && op.Post == gate.TestIAMPermissions && op.URL == "https://cloudresourcemanager.googleapis.com/v3/projects/{project}:testIamPermissions":
		default:
			t.Fatalf("%s is neither a GET nor one of the two reviewed POSTs", op.ID)
		}
	}
	if strings.Join(ids, ",") != "gcp.root_project,gcp.root_organization,gcp.projects,gcp.folders,gcp.project_iam,gcp.folder_iam,gcp.organization_iam,gcp.service_accounts,gcp.service_account_keys,gcp.firewalls,gcp.instances,gcp.forwarding_rules,gcp.sql_instances,gcp.buckets,gcp.bucket_iam,gcp.logging_sinks,gcp.logging_exclusions,gcp.org_policy_pap,gcp.credential_test" {
		t.Fatal(ids)
	}
	if len(RuleIDs()) != 20 {
		t.Fatal(RuleIDs())
	}
}

type senderFunc func(gate.Request) gate.Result

func (f senderFunc) Send(_ context.Context, r gate.Request) gate.Result { return f(r) }

func page(items string, more bool, dropped ...gate.Drop) gate.Result {
	pop := &gate.Population{More: more, Dropped: dropped}
	if len(dropped) > 0 {
		pop.Incomplete = []string{"dropped"}
	}
	return gate.Result{Decision: "sent", Sent: true, RequestID: fmt.Sprint(len(items)), Response: &gate.Response{Status: 200, Body: []byte(items), Population: pop}}
}

const orgAsset = "cloud:gcp:organizations/42"

func orgBind() gate.Result {
	return gate.Result{Decision: "sent", Sent: true, Response: &gate.Response{Status: 200, Body: []byte(`{"organization":"42","state":"ACTIVE","credential":"authorized_user","scopes_known":false}`)}}
}

// An organization of a project, an excluded one and a folder holding one
// more: every parent's two lists are read, breadth first, and an excluded
// project is counted, never named.
func TestOrganizationWalk(t *testing.T) {
	var asked []string
	e := CollectInventory(context.Background(), senderFunc(func(r gate.Request) gate.Result {
		if r.Params["organization"] != "" || r.Params["project"] != "" {
			t.Fatalf("the collector named a root: %+v", r)
		}
		asked = append(asked, r.Op+" "+r.Params["parent"])
		switch r.Op + " " + r.Params["parent"] {
		case OpRootOrganization + " ":
			return orgBind()
		case OpProjects + " organizations/42":
			return page(`[{"name":"projects/1","projectId":"example-prod","parent":"organizations/42","state":"ACTIVE"}]`, false, gate.Drop{Rule: "exclude[0]", Count: 1})
		case OpFolders + " organizations/42":
			return page(`[{"name":"folders/7","parent":"organizations/42","state":"ACTIVE"},{"name":"folders/8","parent":"organizations/42","state":"DELETE_REQUESTED"}]`, false)
		case OpProjects + " folders/7":
			return page(`[{"name":"projects/2","projectId":"example-team","parent":"folders/7","state":"ACTIVE"}]`, false)
		case OpFolders + " folders/7":
			return page(`[]`, false)
		}
		t.Fatalf("unexpected %s", asked[len(asked)-1])
		return gate.Result{}
	}), Target{Asset: orgAsset, Stage: "recon"})
	if len(e.Projects.Items) != 2 || !e.Projects.Complete || e.Excluded != 1 || len(e.Folders.Items) != 2 {
		t.Fatalf("%+v", e)
	}
	if o := e.Outcome(); o.Status != OutcomeComplete {
		t.Fatal(o)
	}
	if listed, whole := e.Listed("example-team"); !listed || !whole {
		t.Fatal("a folder's project was not listed")
	}
	if listed, whole := e.Listed("example-other"); listed || !whole {
		t.Fatal("an absent project was listed")
	}
	b, _ := json.Marshal(e)
	if !strings.Contains(string(b), `"excluded":1`) || !strings.Contains(e.Notes[len(e.Notes)-1].Detail, "projects 2; folders 2; excluded by your exclude entries 1") {
		t.Fatal(e.Notes)
	}
}

func TestWalkStopsAtTheBudgetAndAtARepeatedRefusal(t *testing.T) {
	sends := 0
	e := CollectInventory(context.Background(), senderFunc(func(r gate.Request) gate.Result {
		sends++
		if r.Op == OpRootOrganization {
			return orgBind()
		}
		// Every list is one more page, forever.
		return page(`[]`, true)
	}), Target{Asset: orgAsset})
	if sends != RequestBudget || e.Cut != "limit_reached" || e.Projects.Complete {
		t.Fatalf("%d sends, cut %q", sends, e.Cut)
	}
	if o := e.Outcome(); o.Status != OutcomeIncomplete || o.Reason != "limit_reached" || !strings.Contains(e.Notes[len(e.Notes)-1].Detail, "Counts are lower bounds") {
		t.Fatal(o, e.Notes)
	}
	sends = 0
	e = CollectInventory(context.Background(), senderFunc(func(r gate.Request) gate.Result {
		sends++
		if r.Op == OpRootOrganization {
			return orgBind()
		}
		return gate.Result{Decision: "unavailable:quota_project", Reason: "unavailable:quota_project", Repeats: true, Sent: true}
	}), Target{Asset: orgAsset})
	if sends != 2 || e.Cut != "unavailable:quota_project" || e.Outcome().Reason != "unavailable:quota_project" {
		t.Fatalf("%d sends, %+v", sends, e.Outcome())
	}
}

func TestBindNeedsTheGateSummaryOfTheDeclaredRoot(t *testing.T) {
	for _, tc := range []struct {
		name, asset, body string
		bound             bool
	}{
		{"project", "cloud:gcp:example-prod", `{"project":"example-prod","number":"1","state":"ACTIVE","scopes_known":true}`, true},
		{"another project", "cloud:gcp:example-prod", `{"project":"example-dev","number":"1","state":"ACTIVE"}`, false},
		{"no number", "cloud:gcp:example-prod", `{"project":"example-prod","state":"ACTIVE"}`, false},
		{"another organization", orgAsset, `{"organization":"43","state":"ACTIVE"}`, false},
		{"not json", orgAsset, `[`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := CollectInventory(context.Background(), senderFunc(func(r gate.Request) gate.Result {
				if r.Op != OpRootProject && r.Op != OpRootOrganization {
					t.Fatalf("read %s before the bind", r.Op)
				}
				return gate.Result{Decision: "sent", Response: &gate.Response{Status: 200, Body: []byte(tc.body)}}
			}), Target{Asset: tc.asset})
			if e.Binding.Bound() != tc.bound || (e.Outcome().Status == OutcomeComplete) != tc.bound {
				t.Fatalf("%+v", e)
			}
		})
	}
	e := CollectInventory(context.Background(), senderFunc(func(gate.Request) gate.Result {
		return gate.Result{Decision: "refused:no_credentials", Reason: "no_credentials", Detail: "no Google credential file"}
	}), Target{Asset: orgAsset})
	if o := e.Outcome(); o.Reason != "no_credentials" || len(e.Walk) != 0 {
		t.Fatal(o)
	}
	e = CollectInventory(context.Background(), senderFunc(func(gate.Request) gate.Result {
		return gate.Result{Decision: "sent", Response: &gate.Response{Status: 200, Body: []byte(`{"project":"example-prod","number":"1","state":"DELETE_REQUESTED"}`)}}
	}), Target{Asset: "cloud:gcp:example-prod"})
	if o := e.Outcome(); o.Reason != "unavailable:project_inactive" {
		t.Fatal(o)
	}
}

// A credential without the list permission: the walk's reason is the
// permission, never a bare failure.
func TestWalkCarriesTheFailingReadsReason(t *testing.T) {
	e := CollectInventory(context.Background(), senderFunc(func(r gate.Request) gate.Result {
		if r.Op == OpRootOrganization {
			return orgBind()
		}
		return gate.Result{Decision: "sent", Sent: true, Reason: "insufficient_permission:resourcemanager.projects.list", Detail: "grant the credential Browser (roles/browser) on the cloud root"}
	}), Target{Asset: orgAsset})
	if o := e.Outcome(); o.Reason != "insufficient_permission:resourcemanager.projects.list" || e.Projects.Complete {
		t.Fatal(o)
	}
	if !strings.Contains(e.Notes[len(e.Notes)-1].Detail, "Browser") {
		t.Fatal(e.Notes)
	}
}
