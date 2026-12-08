package gcp

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/b87/scheck/internal/engagement/gate"
	"github.com/b87/scheck/internal/policy"
)

const (
	// RequestBudget bounds the requests one cloud root may send in a run,
	// whatever its size; a cut marks the population limit_reached
	// (docs/spec/gcp-collector.md, "Roots and binding", "Limits"; Open
	// decision 25).
	RequestBudget = 4000
	// maxDepth is Google's folder nesting limit: a walk deeper than this
	// is not a hierarchy Google returns, so it stops there and is cut.
	maxDepth = 10

	prefix    = "cloud:gcp:"
	orgPrefix = "cloud:gcp:organizations/"
)

// Sender is the collector's only access to the gate.
type Sender interface {
	Send(context.Context, gate.Request) gate.Result
}

// Target is a declared cloud root, never a provider-returned selector.
type Target struct{ Asset, Stage string }

// Read is one request as the gate answered it.
type Read struct {
	Op          string           `json:"op"`
	RequestID   string           `json:"request_id"`
	Decision    string           `json:"decision"`
	Reason      string           `json:"reason,omitempty"`
	Detail      string           `json:"detail,omitempty"`
	Status      int              `json:"status,omitempty"`
	Parent      string           `json:"parent,omitempty"`
	Population  *gate.Population `json:"population,omitempty"`
	Truncated   bool             `json:"truncated,omitempty"`
	Redactions  []policy.Hit     `json:"redactions,omitempty"`
	CollectedAt time.Time        `json:"collected_at,omitzero"`
	// Repeats says the gate would end every later GCP read alike, so the
	// walk stopped.
	Repeats bool `json:"repeats,omitempty"`
	// Sent says the gate sent the request: what the request budget counts.
	Sent bool `json:"sent,omitempty"`
}

func readOf(op, parent string, r gate.Result) Read {
	out := Read{Op: op, Parent: parent, RequestID: r.RequestID, Decision: r.Decision, Reason: r.Reason, Detail: r.Detail, Repeats: r.Repeats, Sent: r.Sent}
	if r.Response != nil {
		out.Status, out.Population, out.Truncated = r.Response.Status, r.Response.Population, r.Response.Truncated
		out.Redactions, out.CollectedAt = r.Response.Redactions, r.Response.CollectedAt
	}
	return out
}

// Binding is what the gate's root bind established: the declared root,
// never a value the provider chose.
type Binding struct {
	// Project and Number are a project root's, Parent the kind of its
	// parent (organization, folder or none; never its id); Organization an
	// organization root's number.
	Project      string `json:"project,omitempty"`
	Number       string `json:"number,omitempty"`
	Parent       string `json:"parent,omitempty"`
	Organization string `json:"organization,omitempty"`
	State        string `json:"state,omitempty"`
	// Credential is the credential file's kind; Principal a service
	// account's email, never a person's.
	Credential  string   `json:"credential,omitempty"`
	Principal   string   `json:"principal,omitempty"`
	Scopes      []string `json:"scopes,omitempty"`
	ScopesKnown bool     `json:"scopes_known"`
	Read        Read     `json:"read"`
}

// Bound says the gate bound the declared root.
func (b Binding) Bound() bool { return b.State != "" }

// Who words the credential the root was read as. A service account whose
// address the redactor matched is still a service account: the gate drops
// the address, never the credential's kind.
func (b Binding) Who() string {
	switch {
	case b.Principal != "":
		return "service account " + b.Principal
	case b.Credential == "service_account":
		return "a service account (its address redacted)"
	}
	return "a user credential (application default credentials)"
}

// Project is one project the organization's walk kept.
type Project struct {
	ID     string `json:"project_id"`
	Number string `json:"number"`
	Parent string `json:"parent"`
	State  string `json:"state"`
}

// Folder is one folder the walk kept.
type Folder struct {
	ID     string `json:"id"`
	Parent string `json:"parent"`
	State  string `json:"state"`
}

// Population is a list the walk read: Complete only when every list was
// read to its last page and no item was dropped for any reason but an
// exclude entry.
type Population[T any] struct {
	Items    []T      `json:"items"`
	Complete bool     `json:"complete"`
	Gaps     []string `json:"gaps,omitempty"`
}

// Note is a readout line the collector words.
type Note struct {
	Kind   string `json:"kind"`
	Source string `json:"source"`
	Detail string `json:"detail"`
}

// Evidence is what Recon read of a cloud root.
type Evidence struct {
	Binding  Binding             `json:"binding"`
	Projects Population[Project] `json:"projects"`
	Folders  Population[Folder]  `json:"folders"`
	// Excluded counts the projects exclude entries dropped; never named.
	Excluded int    `json:"excluded,omitempty"`
	Walk     []Read `json:"walk,omitempty"`
	// Cut is why the walk stopped short: limit_reached for the request
	// budget, the depth cap or a page cap, else the reason of the read
	// that ended it.
	Cut   string `json:"cut,omitempty"`
	Notes []Note `json:"notes"`
	// Credential is the credential check Recon sent after the bind and the
	// walk (docs/spec/gcp-collector.md, "The credential check").
	Credential *CredentialCheck `json:"credential,omitempty"`
	// Check is what Check read of the root's selected projects: nil until
	// Check runs (docs/spec/gcp-collector.md, "The shape of a run").
	Check *Checked `json:"check,omitempty"`
	asset string
	// failed is the reason of the first list read that failed, the
	// walk's reason when nothing stopped it outright.
	failed string
}

// Reads are every request the collector made, in order.
func (e Evidence) Reads() []Read {
	out := append([]Read{e.Binding.Read}, e.Walk...)
	if e.Credential != nil {
		for _, p := range e.Credential.Projects {
			out = append(out, p.Read)
		}
	}
	if e.Check != nil {
		out = append(out, e.Check.reads()...)
	}
	return out
}

// spent counts the requests the gate sent for the root, against
// RequestBudget.
func (e Evidence) spent() int {
	n := 0
	for _, r := range e.Reads() {
		if r.Sent {
			n++
		}
	}
	return n
}

// Listed says whether the organization's walk kept project id, and whether
// the walk was whole, so that an absent project is not in the organization.
func (e Evidence) Listed(project string) (listed, whole bool) {
	return slices.ContainsFunc(e.Projects.Items, func(p Project) bool { return p.ID == project }), e.Projects.Complete
}

var (
	numberRE  = regexp.MustCompile(`^[0-9]{1,20}$`)
	projectRE = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
)

// Bind reads the declared root. The gate fills its project or
// organization, checks the answer names it, and answers with a summary it
// writes (docs/spec/gcp-collector.md, "Roots and binding").
func Bind(ctx context.Context, g Sender, t Target) Binding {
	op := OpRootProject
	if strings.HasPrefix(t.Asset, orgPrefix) {
		op = OpRootOrganization
	}
	res := g.Send(ctx, gate.Request{Op: op, Asset: t.Asset, Stage: t.Stage, Exists: true})
	b := Binding{Read: readOf(op, "", res)}
	if !res.OK() || res.Response == nil || res.Response.Status != 200 || res.Response.Truncated {
		return b
	}
	var s struct {
		Project      string   `json:"project"`
		Number       string   `json:"number"`
		Parent       string   `json:"parent"`
		Organization string   `json:"organization"`
		State        string   `json:"state"`
		Credential   string   `json:"credential"`
		Principal    string   `json:"principal"`
		Scopes       []string `json:"scopes"`
		ScopesKnown  bool     `json:"scopes_known"`
	}
	root := strings.TrimPrefix(strings.TrimPrefix(t.Asset, orgPrefix), prefix)
	ok := json.Unmarshal(res.Response.Body, &s) == nil && s.State != ""
	if op == OpRootProject {
		ok = ok && s.Project == root && numberRE.MatchString(s.Number)
	} else {
		ok = ok && s.Organization == root
	}
	if !ok {
		b.Read.Decision, b.Read.Reason, b.Read.Detail = "unavailable:binding_summary", "failed", "the gate did not return a recognized binding summary"
		return b
	}
	b.Project, b.Number, b.Parent, b.Organization, b.State = s.Project, s.Number, s.Parent, s.Organization, s.State
	b.Credential, b.Principal, b.Scopes = s.Credential, s.Principal, s.Scopes
	b.ScopesKnown = s.ScopesKnown && len(res.Response.Redactions) == 0
	return b
}

// CollectInventory is what Recon reads of a cloud root: the bind, and for
// an organization its hierarchy, breadth first, each parent's projects and
// folders to the last page, within RequestBudget and Google's nesting
// limit. It gives no verdict.
func CollectInventory(ctx context.Context, g Sender, t Target) Evidence {
	e := Evidence{asset: t.Asset, Notes: []Note{}}
	e.Binding = Bind(ctx, g, t)
	if !e.Binding.Bound() || e.Binding.Organization == "" {
		e.Projects.Complete, e.Folders.Complete = e.Binding.Bound(), e.Binding.Bound()
		e.finish()
		return e
	}
	budget := &counter{left: RequestBudget - 1}
	type level struct {
		parent string
		depth  int
	}
	queue := []level{{parent: "organizations/" + e.Binding.Organization}}
	complete := true
	for len(queue) > 0 && e.Cut == "" {
		l := queue[0]
		queue = queue[1:]
		if l.depth > maxDepth {
			e.Cut, complete = "limit_reached", false
			break
		}
		var projects []Project
		var folders []Folder
		if !e.list(ctx, g, t, budget, OpProjects, l.parent, &projects) || !e.list(ctx, g, t, budget, OpFolders, l.parent, &folders) {
			complete = false
		}
		e.Projects.Items = append(e.Projects.Items, projects...)
		e.Folders.Items = append(e.Folders.Items, folders...)
		for _, f := range folders {
			if f.State == "ACTIVE" {
				queue = append(queue, level{parent: "folders/" + f.ID, depth: l.depth + 1})
			}
		}
	}
	e.Projects.Complete, e.Folders.Complete = complete && e.Cut == "", complete && e.Cut == ""
	if !e.Projects.Complete && e.Cut == "" {
		e.Cut = firstNonEmpty(e.failed, "failed")
	}
	e.finish()
	return e
}

type counter struct{ left int }

// list reads one parent's list of a kind to its last page; false when the
// list is not whole.
func (e *Evidence) list(ctx context.Context, g Sender, t Target, budget *counter, op, parent string, into any) bool {
	req := gate.Request{Op: op, Asset: t.Asset, Stage: t.Stage, Exists: true, Params: map[string]string{"parent": parent}}
	whole := true
	for {
		if budget.left <= 0 {
			e.Cut = "limit_reached"
			return false
		}
		res := g.Send(ctx, req)
		if res.Sent {
			budget.left--
		}
		read := readOf(op, parent, res)
		e.Walk = append(e.Walk, read)
		if !res.OK() || res.Response == nil || res.Response.Population == nil {
			if res.Repeats || res.Reason == "limit_reached" {
				// Every later read would end alike.
				e.Cut = res.Reason
			}
			if e.failed == "" {
				e.failed = res.Reason
			}
			return false
		}
		pop := res.Response.Population
		for _, d := range pop.Dropped {
			if strings.HasPrefix(d.Rule, "exclude[") {
				e.Excluded += d.Count
			} else {
				whole = false
			}
		}
		if slices.ContainsFunc(pop.Incomplete, func(x string) bool { return x != "dropped" }) || res.Response.Truncated {
			whole = false
			if slices.Contains(pop.Incomplete, "page_limit") {
				e.Cut = "limit_reached"
			}
		}
		if !keep(op, parent, res.Response.Body, into) {
			return false
		}
		if !pop.More {
			return whole
		}
		req.NextOf = res.RequestID
	}
}

// keep decodes a page's kept items; the gate already refused a page whose
// items do not name themselves and their parent as asked.
func keep(op, parent string, body []byte, into any) bool {
	var items []struct {
		Name      string `json:"name"`
		ProjectID string `json:"projectId"`
		Parent    string `json:"parent"`
		State     string `json:"state"`
	}
	if json.Unmarshal(body, &items) != nil {
		return false
	}
	for _, it := range items {
		if it.Parent != parent {
			return false
		}
		switch op {
		case OpProjects:
			number, ok := strings.CutPrefix(it.Name, "projects/")
			if !ok || !numberRE.MatchString(number) || !projectRE.MatchString(it.ProjectID) {
				return false
			}
			p := into.(*[]Project)
			*p = append(*p, Project{ID: it.ProjectID, Number: number, Parent: it.Parent, State: it.State})
		case OpFolders:
			id, ok := strings.CutPrefix(it.Name, "folders/")
			if !ok || !numberRE.MatchString(id) {
				return false
			}
			f := into.(*[]Folder)
			*f = append(*f, Folder{ID: id, Parent: it.Parent, State: it.State})
		}
	}
	return true
}

// finish words the notes from what was read.
func (e *Evidence) finish() {
	note := func(text string) {
		e.Notes = append(e.Notes, Note{Kind: "gcp_inventory", Source: e.asset, Detail: text})
	}
	b := e.Binding
	if !b.Bound() {
		note(fmt.Sprintf("%s: %s", b.Read.Op, firstNonEmpty(b.Read.Detail, "the root was not bound; nothing else was read")))
		return
	}
	who := b.Who()
	scopes := "Google did not return the token's scopes"
	if b.ScopesKnown {
		scopes = "Google returned the token's scopes as " + strings.Join(b.Scopes, ", ")
	}
	note("Read as " + who + ". " + scopes + ". A token with the cloud-platform scope can do more than scheck sends; the credential note says which of the write permissions scheck tested it holds.")
	if b.Organization == "" {
		if b.State != "ACTIVE" {
			note("The project's state is " + b.State + ", so nothing in it is read.")
		}
		note("Project bound; Check reads its IAM policy, service accounts and keys, firewall rules, instances, forwarding rules, Cloud SQL instances, storage buckets and their policies, and log sinks and exclusions.")
		return
	}
	count := fmt.Sprintf("%d", len(e.Projects.Items))
	if !e.Projects.Complete {
		count = "at least " + count
	}
	detail := fmt.Sprintf("Organization hierarchy read: projects %s; folders %d", count, len(e.Folders.Items))
	if e.Excluded > 0 {
		detail += fmt.Sprintf("; excluded by your exclude entries %d", e.Excluded)
	}
	note(detail + ". Check reads the IAM policies of the organization, its folders and each project, and each project's service accounts and keys, firewall rules, instances, forwarding rules, Cloud SQL instances, storage buckets and their policies, and log sinks and exclusions.")
	if !e.Projects.Complete {
		why := "a list was not read whole"
		switch e.Cut {
		case "limit_reached":
			why = "the request budget, a page limit or Google's folder depth stopped it"
		default:
			for _, r := range slices.Backward(e.Walk) {
				if r.Reason != "" {
					why = r.Op + ": " + firstNonEmpty(r.Detail, r.Reason)
					break
				}
			}
		}
		note("The hierarchy walk is incomplete (" + why + "). Counts are lower bounds.")
	}
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
