package engagement

import (
	"cmp"
	"context"
	"slices"
	"strings"

	"github.com/b87/scheck/internal/collector/gcp"
	ereport "github.com/b87/scheck/internal/engagement/report"
	"github.com/b87/scheck/internal/finding"
)

// reasonNotInOrganization is a declared project the organization's whole
// walk did not return (docs/spec/gcp-collector.md, "Roots and binding").
const reasonNotInOrganization = "unavailable:not_in_organization"

// collectGCP reads a cloud root's inventory in Recon: the bind and, for an
// organization, its hierarchy. The protocol and the note wording stay in
// the collector; the gate alone binds and admits
// (docs/spec/gcp-collector.md, "The shape of a run").
func (r *run) collectGCP(ctx context.Context, a ResolvedAsset, ra ReconAsset) ReconAsset {
	g, err := r.gateFor(ctx)
	if err != nil {
		ra.Status, ra.Reason, ra.Detail = StatusFailed, ReasonFailed, err.Error()
		r.incomplete(a, ra)
		return ra
	}
	r.o.Log("recon: %s (%s)", a.Name, a.ID)
	ev := gcp.CollectInventory(ctx, g, gcp.Target{Asset: a.ID, Stage: "recon"})
	// The credential check, once the bind and the walk are done, for the
	// projects in Plan's order: an unranked note, like GitHub's
	// (docs/spec/gcp-collector.md, "The credential check").
	if ev.Binding.Bound() {
		ev = gcp.CheckCredential(ctx, g, gcp.Target{Asset: a.ID, Stage: "recon"}, ev, gcp.Select(ev, a.ID, r.gcpView(a)))
		note := gcp.CredentialNote(ev, a.ID)
		ev.Notes = append(ev.Notes, note)
		if q, ok := gcp.QuotaNote(ev, a.ID, a.QuotaProject); ok {
			ev.Notes = append(ev.Notes, q)
		}
		if note.Kind == "gcp_credential_warning" {
			r.o.Log("warning: %s", note.Detail)
		}
	}
	ra.GCP = &ev
	o := ev.Outcome()
	ra.Status, ra.Detail = StatusCollected, o.Detail
	if o.Status != gcp.OutcomeComplete {
		ra.Status, ra.Reason = StatusIncomplete, cmp.Or(o.Reason, ReasonFailed)
		if !ev.Binding.Bound() {
			ra.Status = StatusNotCollected
		}
		r.incomplete(a, ra)
	}
	return ra
}

// placeGCPProjects gives each declared project under an organization root
// the outcome of its root's walk: listed, not in the organization when the
// walk was whole and did not return it (a declared asset not read, so the
// run is incomplete), or the root's own shortfall, already recorded.
func (r *run) placeGCPProjects(doc *ReconDoc) {
	roots := map[string]*ReconAsset{}
	for i := range doc.Assets {
		if ra := &doc.Assets[i]; ra.GCP != nil && ra.Root == ra.ID {
			roots[ra.ID] = ra
		}
	}
	for i := range doc.Assets {
		ra := &doc.Assets[i]
		if ra.Kind != KindCloud || ra.Root == ra.ID || ra.GCP != nil {
			continue
		}
		root := roots[ra.Root]
		ra.Detail = "read with " + ra.Root
		if root == nil {
			ra.Status, ra.Reason = StatusNotCollected, ReasonFailed
			continue
		}
		project := strings.TrimPrefix(ra.ID, "cloud:gcp:")
		listed, whole := root.GCP.Listed(project)
		switch {
		case listed:
			ra.Status, ra.Reason = StatusCollected, ""
		case whole:
			ra.Status, ra.Reason = StatusNotCollected, reasonNotInOrganization
			ra.Detail = "the organization's whole hierarchy, read with " + ra.Root + ", does not hold this project"
			if a, ok := r.asset(ra.Name); ok {
				r.incomplete(a, *ra)
			}
		default:
			ra.Status, ra.Reason = StatusNotCollected, cmp.Or(root.Reason, ReasonFailed)
		}
	}
}

// planGCP orders each cloud root's projects for Check
// (docs/spec/gcp-collector.md, "Roots and binding", "Limits"). It sends
// nothing.
func (r *run) planGCP() []gcp.ProjectSelection {
	var out []gcp.ProjectSelection
	for _, ra := range r.recon.Assets {
		a, ok := r.asset(ra.Name)
		if !ok || ra.GCP == nil || ra.Root != ra.ID {
			continue
		}
		out = append(out, gcp.Select(*ra.GCP, ra.ID, r.gcpView(a)))
	}
	return out
}

// checkGCP reads each cloud root's IAM policies, service accounts and keys
// in Plan's order, then joins them to Recon's evidence in memory for
// Analyze; check.json keeps what Check read. It runs before GitHub: the
// root's token lives about an hour from Recon's.
func (r *run) checkGCP(ctx context.Context, doc *CheckDoc) error {
	for _, sel := range r.planned.GCP {
		i := slices.IndexFunc(r.recon.Assets, func(ra ReconAsset) bool { return ra.ID == sel.Asset })
		if i < 0 || r.recon.Assets[i].GCP == nil || !r.recon.Assets[i].GCP.Binding.Bound() {
			continue
		}
		ra := &r.recon.Assets[i]
		a, _ := r.asset(ra.Name)
		g, err := r.gateFor(ctx)
		if err != nil {
			return err
		}
		r.o.Log("check: %s (%s), %d projects in plan order", a.Name, a.ID, len(sel.Order))
		ev := gcp.CollectProjects(ctx, g, gcp.Target{Asset: a.ID, Stage: "check"}, *ra.GCP, sel)
		ra.GCP = &ev
		doc.Assets = append(doc.Assets, CheckAsset{Name: ra.Name, ID: ra.ID, GCP: ev.Check})
		if ra.Status != StatusCollected {
			continue
		}
		o := ev.Outcome()
		ra.Detail = o.Detail
		if o.Status != gcp.OutcomeComplete {
			ra.Status, ra.Reason = StatusIncomplete, cmp.Or(o.Reason, ReasonFailed)
			r.incomplete(a, *ra)
		}
	}
	return nil
}

// gcpView is what the engagement file tells the GCP collector about a
// root: its people by Workspace and Google address, its expected
// administrators (access.admins by cloud root), the projects under it
// declared as assets, and those data.matters_most names.
func (r *run) gcpView(a ResolvedAsset) gcp.Context {
	view := gcp.Context{Zone: r.zone, Declared: map[string]string{}}
	// access.admins by cloud root: the root's own entry, and under an
	// organization root each project root's own, which wins for the roles
	// on that project. A project root without an entry does not borrow an
	// organization's: its binding does not say which organization holds it
	// (docs/spec/gcp-collector.md, "As built in step 5").
	view.ExpectedAdmins, view.AdminsDeclared = r.res.AdminsFor(a.ID)
	if a.cloudOrg() {
		for _, root := range r.res.Roots {
			if root.Kind != KindCloud || root.cloudOrg() || !Under(root, a.Ref) {
				continue
			}
			if list, ok := r.res.AdminsFor(root.ID); ok {
				if view.ProjectAdmins == nil {
					view.ProjectAdmins = map[string][]string{}
				}
				view.ProjectAdmins[strings.TrimPrefix(root.ID, "cloud:gcp:")] = list
			}
		}
	}
	// A user: member is attributed over people[].workspace and
	// people[].google together.
	for _, handle := range sortedKeys(r.res.People) {
		p := r.res.People[handle]
		view.People = append(view.People, gcp.Person{Handle: handle, Addresses: slices.Concat(p.Workspace, p.Google), Kind: p.Kind})
	}
	for i, b := range r.res.Data.Backups {
		where := b.Where
		if res, ok := b.BackupResource(); ok {
			where += " (" + res.String() + ")"
			view.BackupResources = append(view.BackupResources, gcp.BackupResource{Index: i, Project: res.Project, Kind: res.Kind, Name: res.Name})
		}
		view.Backups = append(view.Backups, where)
	}
	matters := map[string]bool{}
	for _, m := range r.res.Data.MattersMost {
		if id, ok := r.res.AssetID(m.Asset); ok {
			matters[id] = true
		}
	}
	for _, b := range r.res.Assets {
		if b.Kind != KindCloud || b.Root != a.ID || b.ID == a.ID {
			continue
		}
		project := strings.TrimPrefix(b.ID, "cloud:gcp:")
		view.Declared[project] = b.ID
		if matters[b.ID] {
			view.MattersMost = append(view.MattersMost, project)
		}
	}
	if project, ok := strings.CutPrefix(a.ID, "cloud:gcp:"); ok && !strings.HasPrefix(project, "organizations/") && matters[a.ID] {
		view.MattersMost = append(view.MattersMost, project)
	}
	return view
}

// gcpReportInput is a cloud root's report input: its judgments, coverage
// plans and notes, worded by the collector.
func (r *run) gcpReportInput(ra ReconAsset, judged []finding.Judgment, ai *ereport.AssetInput) {
	e := ra.GCP
	ai.Collector, ai.Label = "gcp", "GCP"
	ai.InventoryRead = e.Projects.Complete || len(e.Projects.Items) > 0 || (e.Binding.Bound() && e.Binding.Organization == "")
	ai.PopulationIncomplete = e.PopulationIncomplete()
	if e.Binding.Bound() {
		ai.Judged = judged
		ai.Coverage = e.Coverage()
	}
	identity, source := e.Binding.Who(), "unknown"
	if !e.Binding.Bound() {
		identity = "unknown"
	}
	if e.Binding.ScopesKnown {
		source = "provider"
	}
	ai.NetworkPrincipal = &ereport.Principal{Identity: identity, Scopes: e.Binding.Scopes, ScopesSource: source}
	notes := e.Notes
	if a, ok := r.asset(ra.Name); ok {
		notes = append(slices.Clone(notes), gcp.Notes(*e, ra.ID, r.gcpView(a))...)
	}
	for _, n := range notes {
		ai.InventoryNotes = append(ai.InventoryNotes, ereport.Note{Kind: n.Kind, Source: n.Source, Detail: n.Detail})
	}
	for _, read := range e.Reads() {
		ai.Redactions = append(ai.Redactions, read.Redactions...)
	}
	if r.gate != nil {
		for _, entry := range r.gate.Entries() {
			if entry.Asset == ra.ID {
				ai.NetworkTrace = append(ai.NetworkTrace, ereport.Trace{Request: entry.RequestID, Params: entry.Params, At: entry.Time, Decision: entry.Decision, OutputSHA256: entry.OutputHash})
			}
		}
	}
}
