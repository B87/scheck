package gcp

import (
	"cmp"
	"context"
	"encoding/json"
	"slices"
	"strings"

	"github.com/b87/scheck/internal/engagement/gate"
	"github.com/b87/scheck/internal/finding"
)

// Plan orders a root's projects and Check reads them in that order,
// cheapest reads first, under RequestBudget (docs/spec/gcp-collector.md,
// "Roots and binding", "Limits"; docs/spec/engagement.md, "Plan selection
// and follow-ups"). A budget cut leaves the rest unread: the population is
// a lower bound and no rule disproves from it.

// TiersVersion versions the project tier table and the within-tier order.
const TiersVersion = "gcp-project-tiers:2026-12-08.2"

type tier struct{ basis, source string }

// tiers are the table, 1 to 4; the lowest tier wins. The data.backups
// tier holds the projects whose buckets data.backups[].resource names
// (docs/spec/gcp-collector.md, "Limits").
var tiers = []tier{
	{},
	{"named in data.matters_most", "data.matters_most"},
	{"holding the backups data.backups names", "data.backups"},
	{"declared assets", "assets"},
	{"the rest, by project id", ""},
}

const (
	tierMatters = 1 + iota
	tierBackups
	tierDeclared
	tierRest
)

// SelectedProject is one project in Plan's order.
type SelectedProject struct {
	ID     string `json:"project_id"`
	Number string `json:"number,omitempty"`
	// Parent is the kind of the project's parent: organization, folder or
	// none (never its id).
	Parent string `json:"parent"`
	Tier   int    `json:"tier"`
	Basis  string `json:"basis"`
}

// ProjectSelection is Plan's order of one root's projects.
type ProjectSelection struct {
	Asset   string `json:"asset"`
	Version string `json:"tiers_version"`
	InScope int    `json:"in_scope"`
	// InScopeAtLeast is true when the organization's walk was not whole.
	InScopeAtLeast bool              `json:"in_scope_at_least,omitempty"`
	Order          []SelectedProject `json:"order"`
	// Inactive are projects the walk returned that are not ACTIVE: never
	// read.
	Inactive []string `json:"inactive,omitempty"`
}

// Select orders the root's active projects by the tier table, from what
// Recon read and the declarations in c. It sends nothing.
func Select(e Evidence, asset string, c Context) ProjectSelection {
	sel := ProjectSelection{Asset: asset, Version: TiersVersion, Order: []SelectedProject{}}
	b := e.Binding
	if !b.Bound() {
		return sel
	}
	if b.Organization == "" {
		sel.InScope = 1
		if b.State != "ACTIVE" {
			sel.Inactive = []string{b.Project}
			return sel
		}
		sel.Order = append(sel.Order, SelectedProject{ID: b.Project, Number: b.Number, Parent: b.Parent, Tier: tierDeclared, Basis: tiers[tierDeclared].basis})
		return sel
	}
	sel.InScopeAtLeast = !e.Projects.Complete
	for _, p := range e.Projects.Items {
		if p.State != "ACTIVE" {
			sel.Inactive = append(sel.Inactive, p.ID)
			continue
		}
		sel.InScope++
		t := tierRest
		switch {
		case slices.Contains(c.MattersMost, p.ID):
			t = tierMatters
		case slices.ContainsFunc(c.BackupResources, func(b BackupResource) bool { return b.Project == p.ID }):
			t = tierBackups
		case c.Declared[p.ID] != "":
			t = tierDeclared
		}
		kind, _, _ := strings.Cut(p.Parent, "s/")
		sel.Order = append(sel.Order, SelectedProject{ID: p.ID, Number: p.Number, Parent: kind, Tier: t, Basis: tiers[t].basis})
	}
	slices.SortStableFunc(sel.Order, func(a, b SelectedProject) int {
		return cmp.Or(a.Tier-b.Tier, strings.Compare(a.ID, b.ID))
	})
	return sel
}

// Counts are the selection's tiers with how many projects each holds.
func (s ProjectSelection) Counts() []finding.SelectionTier {
	return tierCounts(s.Order, len(s.Order))
}

func tierCounts(order []SelectedProject, n int) []finding.SelectionTier {
	counts := map[int]int{}
	for _, p := range order[:n] {
		counts[p.Tier]++
	}
	out := []finding.SelectionTier{}
	for t := 1; t < len(tiers); t++ {
		if counts[t] > 0 {
			out = append(out, finding.SelectionTier{Basis: tiers[t].basis, Source: tiers[t].source, Count: counts[t]})
		}
	}
	return out
}

// Checked is what Check read of a root: the organization's and its
// folders' policies, and each selected project's policy, service accounts,
// keys, buckets and their policies, firewall rules, instances, forwarding
// rules, Cloud SQL instances, log sinks and exclusions, in Plan's order.
type Checked struct {
	Organization *PolicyRead   `json:"organization,omitempty"`
	Folders      []PolicyRead  `json:"folders,omitempty"`
	Projects     []ProjectRead `json:"projects"`
	// Selection is the project population Check reached: how many of the
	// selected projects it read, and what chose them.
	Selection finding.Selection `json:"selection"`
	// Cut is why Check stopped before every selected project: limit_reached
	// for the request budget, else the reason of the read that ended every
	// later one.
	Cut string `json:"cut,omitempty"`
}

func (c *Checked) reads() []Read {
	var out []Read
	if c.Organization != nil {
		out = append(out, c.Organization.Read)
	}
	for _, f := range c.Folders {
		out = append(out, f.Read)
	}
	for _, p := range c.Projects {
		out = append(out, p.Policy.Read)
		out = append(out, p.Accounts.Reads...)
		for _, k := range p.Keys {
			out = append(out, k.Read)
		}
		out = append(out, p.Buckets.Reads...)
		for _, bp := range p.BucketPolicies {
			out = append(out, bp.Policy.Read)
		}
		out = slices.Concat(out, p.Firewalls.Reads, p.Instances.Reads, p.ForwardingRules.Reads, p.SQL.Reads, p.Sinks.Reads, p.Exclusions.Reads)
		if p.PAP != nil {
			out = append(out, p.PAP.Read)
		}
	}
	return out
}

// ProjectRead is what Check read of one project.
type ProjectRead struct {
	ID     string `json:"project_id"`
	Number string `json:"number,omitempty"`
	// Parent is the kind of the project's parent.
	Parent   string       `json:"parent"`
	Policy   PolicyRead   `json:"policy"`
	Accounts AccountsRead `json:"service_accounts"`
	Keys     []KeyList    `json:"keys,omitempty"`
	// The network and database reads of step 3: each list as read, empty
	// with no reads when Check stopped before it.
	Firewalls       ListRead[Firewall]       `json:"firewalls"`
	Instances       ListRead[Instance]       `json:"instances"`
	ForwardingRules ListRead[ForwardingRule] `json:"forwarding_rules"`
	SQL             ListRead[SQLInstance]    `json:"sql_instances"`
	// The storage and logging reads of step 4: the buckets and each one's
	// policy, the log sinks and exclusions, and the effective public
	// access prevention, read only for a project with an organization
	// parent that holds a bucket not enforcing it on its own.
	Buckets        ListRead[Bucket]    `json:"buckets"`
	BucketPolicies []BucketPolicy      `json:"bucket_policies,omitempty"`
	Sinks          ListRead[Sink]      `json:"sinks"`
	Exclusions     ListRead[Exclusion] `json:"exclusions"`
	PAP            *EffectivePolicy    `json:"public_access_prevention,omitempty"`
}

// AccountsRead is a project's service account list.
type AccountsRead struct {
	Items    []ServiceAccount `json:"items"`
	Complete bool             `json:"complete"`
	Reads    []Read           `json:"reads"`
}

// ServiceAccount is one listed account. Disabled is false when Google left
// it out (absentMeans, "Recognized absence"), nil when it was there but not
// a boolean, which is not recognized.
type ServiceAccount struct {
	Email    string `json:"email"`
	Disabled *bool  `json:"disabled,omitempty"`
}

// stop says a read ends every later read of the root: the gate's session
// stopped (a quota project, an expired token) or a rate limit.
func stop(r Read) bool {
	return r.Repeats || r.Reason == "limit_reached"
}

// CollectProjects is Check for one root: the organization's and its
// folders' policies, then each selected project in Plan's order, each
// project's policy, service accounts, keys, firewall rules, instances,
// forwarding rules, Cloud SQL instances, buckets and their policies, and
// log sinks and exclusions before the next project,
// within what RequestBudget leaves after Recon. It gives no verdict.
func CollectProjects(ctx context.Context, g Sender, t Target, e Evidence, sel ProjectSelection) Evidence {
	c := &Checked{Projects: []ProjectRead{}}
	e.Check = c
	budget := &counter{left: RequestBudget - e.spent()}
	send := func(req gate.Request) (gate.Result, bool) {
		if budget.left <= 0 {
			c.Cut = "limit_reached"
			return gate.Result{}, false
		}
		res := g.Send(ctx, req)
		if res.Sent {
			budget.left--
		}
		return res, true
	}
	org := e.Binding.Organization != ""
	if e.Binding.Bound() && org {
		req := gate.Request{Op: OpOrganizationIAM, Asset: t.Asset, Stage: t.Stage}
		if res, ok := send(req); ok {
			p := readPolicy("gcp:organizations/"+e.Binding.Organization, readOf(OpOrganizationIAM, "", res), res)
			c.Organization = &p
			if stop(p.Read) {
				c.Cut = p.Read.Reason
			}
		}
		for _, f := range e.Folders.Items {
			if c.Cut != "" || f.State != "ACTIVE" {
				continue
			}
			res, ok := send(gate.Request{Op: OpFolderIAM, Asset: t.Asset, Stage: t.Stage, Params: map[string]string{"folder": f.ID}})
			if !ok {
				break
			}
			p := readPolicy("gcp:folders/"+f.ID, readOf(OpFolderIAM, "", res), res)
			c.Folders = append(c.Folders, p)
			if stop(p.Read) {
				c.Cut = p.Read.Reason
			}
		}
	}
	read := 0
	for _, sp := range sel.Order {
		if c.Cut != "" {
			break
		}
		params := map[string]string{}
		if org {
			params["project"] = sp.ID
		}
		pr := ProjectRead{ID: sp.ID, Number: sp.Number, Parent: sp.Parent, Accounts: AccountsRead{Items: []ServiceAccount{}, Reads: []Read{}},
			Firewalls: emptyList[Firewall](), Instances: emptyList[Instance](), ForwardingRules: emptyList[ForwardingRule](), SQL: emptyList[SQLInstance](),
			Buckets: emptyList[Bucket](), Sinks: emptyList[Sink](), Exclusions: emptyList[Exclusion]()}
		res, ok := send(gate.Request{Op: OpProjectIAM, Asset: t.Asset, Stage: t.Stage, Params: params})
		if !ok {
			break
		}
		pr.Policy = readPolicy("gcp:"+sp.ID, readOf(OpProjectIAM, "", res), res)
		if stop(pr.Policy.Read) {
			c.Cut = pr.Policy.Read.Reason
		}
		if c.Cut == "" {
			pr.Accounts = listAccounts(t, params, send, c)
		}
		for _, a := range pr.Accounts.Items {
			if c.Cut != "" {
				break
			}
			if a.Disabled != nil && *a.Disabled {
				// A disabled account's keys cannot be used: not read.
				continue
			}
			kp := map[string]string{"service_account": a.Email}
			if org {
				kp["project"] = sp.ID
			}
			res, ok := send(gate.Request{Op: OpServiceAccountKeys, Asset: t.Asset, Stage: t.Stage, Params: kp})
			if !ok {
				break
			}
			kl := readKeys(a.Email, readOf(OpServiceAccountKeys, "", res), res)
			pr.Keys = append(pr.Keys, kl)
			if stop(kl.Read) {
				c.Cut = kl.Read.Reason
			}
		}
		// Then the network and database reads, cheapest first: the
		// firewall rules, the instances and forwarding rules they reach,
		// and the Cloud SQL instances (docs/spec/gcp-collector.md, "Reads
		// and projections"). A failure here is that family's; only a cut
		// that ends every later read stops the project.
		lp := map[string]string{}
		if org {
			lp["project"] = sp.ID
		}
		// The buckets and each one's policy, before the network reads
		// (docs/spec/gcp-collector.md, "Reads and projections").
		if c.Cut == "" {
			pr.Buckets = readList(OpBuckets, t, lp, send, c, decodeBucket)
		}
		for _, b := range pr.Buckets.Items {
			if c.Cut != "" {
				break
			}
			bp := map[string]string{"bucket": b.Name}
			if org {
				bp["project"] = sp.ID
			}
			res, ok := send(gate.Request{Op: OpBucketIAM, Asset: t.Asset, Stage: t.Stage, Params: bp, Exists: true})
			if !ok {
				break
			}
			pol := readPolicy("gcp:"+sp.ID+"/buckets/"+b.Name, readOf(OpBucketIAM, "", res), res)
			pr.BucketPolicies = append(pr.BucketPolicies, BucketPolicy{Bucket: b.Name, Policy: pol})
			if stop(pol.Read) {
				c.Cut = pol.Read.Reason
			}
		}
		if c.Cut == "" {
			pr.Firewalls = readList(OpFirewalls, t, lp, send, c, decodeFirewall)
		}
		if c.Cut == "" {
			pr.Instances = readList(OpInstances, t, lp, send, c, decodeInstance(sp.ID))
		}
		if c.Cut == "" {
			pr.ForwardingRules = readList(OpForwardingRules, t, lp, send, c, decodeForwardingRule)
		}
		if c.Cut == "" {
			pr.SQL = readList(OpSQLInstances, t, lp, send, c, decodeSQLInstance)
		}
		if c.Cut == "" {
			pr.Sinks = readList(OpLoggingSinks, t, lp, send, c, decodeSink)
		}
		if c.Cut == "" {
			pr.Exclusions = readList(OpLoggingExclusions, t, lp, send, c, decodeExclusion)
		}
		// The optional organization policy read: only where a bucket
		// inherits public access prevention from an organization.
		if c.Cut == "" && (org || sp.Parent == "organization" || sp.Parent == "folder") &&
			slices.ContainsFunc(pr.Buckets.Items, func(b Bucket) bool { return b.PAP != "enforced" }) {
			if res, ok := send(gate.Request{Op: OpOrgPolicyPAP, Asset: t.Asset, Stage: t.Stage, Params: lp, Exists: true}); ok {
				read := readOf(OpOrgPolicyPAP, "", res)
				var body []byte
				if res.Response != nil {
					body = res.Response.Body
				}
				ep := readEffective(read, body)
				pr.PAP = &ep
				if stop(read) {
					c.Cut = read.Reason
				}
			}
		}
		c.Projects = append(c.Projects, pr)
		if c.Cut == "" {
			read++
		}
	}
	c.Selection = finding.Selection{Kind: "projects", Unit: "projects", Tiers: tierCounts(sel.Order, min(read, len(sel.Order))),
		Fallback: tiers[tierRest].basis, Read: read, InScope: sel.InScope, InScopeAtLeast: sel.InScopeAtLeast,
		Spent: RequestBudget - budget.left, Budget: RequestBudget}
	return e
}

// listAccounts reads a project's service accounts to the last page.
func listAccounts(t Target, params map[string]string, send func(gate.Request) (gate.Result, bool), c *Checked) AccountsRead {
	out := AccountsRead{Items: []ServiceAccount{}, Reads: []Read{}}
	req := gate.Request{Op: OpServiceAccounts, Asset: t.Asset, Stage: t.Stage, Params: params}
	whole := true
	for {
		res, ok := send(req)
		if !ok {
			return out
		}
		read := readOf(OpServiceAccounts, "", res)
		out.Reads = append(out.Reads, read)
		if !res.OK() || res.Response == nil || res.Response.Status != 200 || res.Response.Population == nil {
			if stop(read) {
				c.Cut = read.Reason
			}
			return out
		}
		pop := res.Response.Population
		if len(pop.Dropped) > 0 || len(pop.Incomplete) > 0 || res.Response.Truncated {
			whole = false
		}
		var items []map[string]any
		if json.Unmarshal(res.Response.Body, &items) != nil {
			return out
		}
		for _, it := range items {
			email, ok := it["email"].(string)
			if !ok || email == "" || strings.Contains(email, "[REDACTED:") {
				// An account that does not name itself cannot be judged;
				// the list no longer shows every account.
				whole = false
				continue
			}
			a := ServiceAccount{Email: strings.ToLower(email)}
			// As a key's: present and not a boolean (null included) is
			// unrecognized; absent is false, as the table pins it.
			if d, ok := it["disabled"].(bool); ok {
				a.Disabled = &d
			} else if _, present := it["disabled"]; present {
				whole = false
			} else if absentMeans["service_account.disabled"] {
				f := false
				a.Disabled = &f
			}
			out.Items = append(out.Items, a)
		}
		if !pop.More {
			out.Complete = whole
			return out
		}
		req.NextOf = res.RequestID
	}
}

func emptyList[T any]() ListRead[T] { return ListRead[T]{Items: []T{}, Reads: []Read{}} }
