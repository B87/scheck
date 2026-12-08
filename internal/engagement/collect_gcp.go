package engagement

import (
	"cmp"
	"context"
	"strings"

	"github.com/b87/scheck/internal/collector/gcp"
	ereport "github.com/b87/scheck/internal/engagement/report"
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

// gcpReportInput is a cloud root's report input: inventory only, so every
// cloud row says no GCP control was assessed.
func (r *run) gcpReportInput(ra ReconAsset, ai *ereport.AssetInput) {
	e := ra.GCP
	ai.Collector, ai.Label = "gcp", "GCP"
	ai.InventoryRead = e.Projects.Complete || len(e.Projects.Items) > 0 || (e.Binding.Bound() && e.Binding.Organization == "")
	ai.PopulationIncomplete = !e.Projects.Complete
	identity, source := e.Binding.Who(), "unknown"
	if !e.Binding.Bound() {
		identity = "unknown"
	}
	if e.Binding.ScopesKnown {
		source = "provider"
	}
	ai.NetworkPrincipal = &ereport.Principal{Identity: identity, Scopes: e.Binding.Scopes, ScopesSource: source}
	for _, n := range e.Notes {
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
