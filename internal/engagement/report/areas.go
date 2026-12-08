package report

import (
	"slices"
	"strings"

	"github.com/b87/scheck/internal/check"
	"github.com/b87/scheck/internal/finding"
	"github.com/b87/scheck/internal/policy"
)

// feeds says whether an asset's kind is read for an area once its
// collector exists: Workspace and GitHub tenants for identity, a GitHub
// organization and repositories for secrets and CI/CD, cloud projects for
// cloud and data, domains and URLs for the external surface, web and email,
// and any asset whose collector gave a coverage plan for the area
// (docs/spec/report.md, "Coverage").
func feeds(area finding.Area, a AssetInput) bool {
	// A collector that words a coverage plan for an area reads it.
	return planOf(a, area) != nil || declaredFeeds(area, a)
}

// declaredFeeds says an asset's kind is read for an area, plan or not.
func declaredFeeds(area finding.Area, a AssetInput) bool {
	github := strings.HasPrefix(a.ID, "saas:github:")
	switch area {
	case finding.AreaIdentity:
		return a.Kind == "saas" || (a.Kind == "repo" && a.Collector == "github" && slices.ContainsFunc(a.Judged, func(j Judgment) bool {
			return j.ID == finding.IDIdentityUnattributedAdmin || j.ID == finding.IDIdentityFormerPersonHasAccess || j.ID == finding.IDGitHubOutsideAdminOnProduction
		}))
	case finding.AreaSecrets:
		return a.Kind == "domain" || a.Kind == "url" || a.Kind == "repo" || github
	case finding.AreaCICD:
		return a.Kind == "repo" || github
	case finding.AreaCloud, finding.AreaData:
		return a.Kind == "cloud"
	case finding.AreaExternal:
		return a.Kind == "domain" || a.Kind == "url" || a.Kind == "network"
	case finding.AreaWeb:
		return a.Kind == "url" || a.Kind == "domain"
	case finding.AreaHosts:
		return a.Kind == "host"
	case finding.AreaEmail:
		return a.Kind == "domain"
	case finding.AreaLogging:
		return a.Kind == "cloud" || (a.Kind == "saas" && !github)
	}
	return false
}

// outside are the rows scheck covers in no mode; they print on every run
// and never fold (docs/spec/report.md, "Coverage").
var outside = []Row{
	{Area: "endpoints", Mark: "outside_scheck", Reasons: []ReasonDetail{},
		Detail: "scheck reads the settings of the hosts you list; it does not look for malware, infostealers or signs of " +
			"compromise on any of them, and laptops you did not list were not looked at"},
	{Area: "application_logic", Mark: "outside_scheck", Reasons: []ReasonDetail{},
		Detail: "authenticated testing of access control and business rules"},
	{Area: "processes", Mark: "outside_scheck", Reasons: []ReasonDetail{},
		Detail: "whether offboarding, incident response, backup restore tests and vendor reviews are done as written"},
	{Area: "lookalike_domains", Mark: "outside_scheck", Reasons: []ReasonDetail{},
		Detail: "registrations of names you do not own"},
}

func (b *builder) coverage() []Row {
	var rows []Row
	for _, area := range finding.Areas {
		var row Row
		// A declaration never hides a finding: an area with one fired in it
		// is built as if not_used did not name it (docs/spec/report.md,
		// "Coverage").
		found := slices.ContainsFunc(b.r.Findings, func(f Finding) bool { return f.Area == string(area) })
		switch {
		case slices.Contains(b.in.NotUsed, string(area)) && !found:
			row = Row{Area: string(area), Mark: "not_applicable", Reasons: []ReasonDetail{},
				Detail: "you declared it does not apply (not_used)"}
		case area == finding.AreaHosts:
			row = b.hostsRow()
		case len(b.judged(area)) > 0:
			row = b.judgedRow(area, b.judged(area))
		default:
			row = b.areaRow(area)
		}
		for _, n := range b.in.ContextNotes {
			if n.Area == string(area) {
				row.ContextNotes = append(row.ContextNotes, n.Note)
			}
		}
		for _, d := range b.in.Declarations {
			if d.Area == string(area) {
				row.DeclaredNotVerified = append(row.DeclaredNotVerified, Note{Kind: "declared_not_verified", Source: d.Source, Detail: d.Detail})
			}
		}
		rows = append(rows, withFixedList(row, area, b.builtFixed(area)))
	}
	for _, tool := range b.in.OtherTools {
		rows = append(rows, Row{Area: "other_saas", Tool: tool, Mark: "not_assessed",
			Reasons: []ReasonDetail{{Reason: "collector_not_built"}}})
	}
	return append(rows, outside...)
}

// judged are the assets feeding area that a network collector read: the
// domain collector feeds the external and email rows.
func (b *builder) judged(area finding.Area) []AssetInput {
	var out []AssetInput
	for _, a := range b.in.Assets {
		if a.Host != nil && planOf(a, area) != nil {
			// A host's multi-fact rules word their coverage as a plan.
			out = append(out, a)
			continue
		}
		// Logging is judged only by a collector that words a plan for it (the
		// GCP audit log rules): a Workspace tenant feeds the row with none.
		logging := area == finding.AreaLogging && planOf(a, area) != nil
		if (a.Collector == "web" || (a.Label != "" && len(a.Judged) > 0)) && feeds(area, a) && (area == finding.AreaExternal || area == finding.AreaEmail || area == finding.AreaWeb || area == finding.AreaSecrets || area == finding.AreaIdentity || area == finding.AreaCICD || area == finding.AreaCloud || area == finding.AreaData || logging) {
			out = append(out, a)
		}
	}
	return out
}

// areaRow is an area no collector in this build reads: not declared, or
// declared and not read.
func (b *builder) areaRow(area finding.Area) Row {
	row := Row{Area: string(area), Mark: "not_assessed", Reasons: []ReasonDetail{}}
	var fed []string
	read := 0
	for _, a := range b.in.Assets {
		if !feeds(area, a) {
			continue
		}
		fed = append(fed, a.Name)
		if a.Label != "" {
			if a.InventoryRead {
				read++
			}
			// A judged Workspace tenant's logging limits are the area's
			// fixed list, printed once.
			// "Inventory only" is a limit on an inventory that was read.
			switch {
			case !a.InventoryRead || a.Collector == "workspace" && len(a.Judged) > 0:
			case len(a.Judged) > 0 || a.Collector == "gcp" && slices.ContainsFunc(b.in.Assets, func(x AssetInput) bool { return x.ID == a.ReadWith && len(x.Judged) > 0 }):
				// A collector that judged other areas, for this asset or
				// with its root, built no rule here.
				detail := a.Name + ": no " + a.Label + " rule for this area is built in this version"
				row.Reasons = appendReason(row.Reasons, ReasonDetail{Reason: "no_rule", Detail: detail})
			default:
				detail := a.Name + ": inventory only; no " + a.Label + " security control was assessed"
				row.Reasons = appendReason(row.Reasons, ReasonDetail{Reason: "no_rule", Detail: detail})
			}
			if a.NetworkPrincipal != nil {
				row.Principals = append(row.Principals, *a.NetworkPrincipal)
			}
			if a.Reason != "" {
				row.Reasons = appendReason(row.Reasons, ReasonDetail{Reason: inventoryCoverageReason(a), Detail: a.Name})
			}
		} else {
			row.Reasons = appendReason(row.Reasons, ReasonDetail{Reason: "collector_not_built", Detail: a.Name})
		}
	}
	if len(fed) == 0 {
		row.Reasons = append(row.Reasons, ReasonDetail{Reason: "not_declared"})
		return row
	}
	row.Population = &Population{Kind: "assets", InScope: len(fed), Read: read}
	return row
}

// hostsRow aggregates every host asset: one block of domains per host,
// marked from the rules that decided, never from the checks that ran
// (docs/spec/report.md, "Coverage", "The Hosts row").
func (b *builder) hostsRow() Row {
	row := Row{Area: string(finding.AreaHosts), Reasons: []ReasonDetail{}}
	var hosts, read int
	assessed, some := true, false
	for _, a := range b.in.Assets {
		if a.Kind != "host" {
			continue
		}
		hosts++
		v := b.hosts[a.ID]
		if v == nil {
			assessed = false
			reason := a.Reason
			if a.Status == statusRefused {
				reason = "refused"
			}
			row.Reasons = appendReason(row.Reasons, ReasonDetail{Reason: reason, Detail: a.Name})
			continue
		}
		read++
		row.AssetsCovered = append(row.AssetsCovered, a.ID)
		row.Principals = append(row.Principals, Principal{Identity: v.h.User, Elevation: v.env.Host.Elevation, ScopesSource: "provider"})
		if a.Status == statusIncomplete {
			assessed = false
			reason := "limit_reached"
			if v.h.Lost != "" {
				reason = "failed"
			}
			row.Reasons = appendReason(row.Reasons, ReasonDetail{Reason: reason, Detail: a.Name})
		}
		for _, si := range v.domains() {
			row.SubItems = append(row.SubItems, si)
			if si.Mark != "assessed" && si.Mark != "not_applicable" {
				assessed = false
			}
			if si.Mark == "assessed" || si.Mark == "partial" {
				some = true
			}
			for _, r := range si.Reasons {
				row.Reasons = appendReason(row.Reasons, ReasonDetail{Reason: r.Reason})
			}
		}
		if len(v.domains()) == 0 {
			// A collected host the report cannot place in any domain read
			// nothing a rule or a person could use: never "checked".
			assessed = false
			row.Reasons = appendReason(row.Reasons, ReasonDetail{Reason: "unavailable:empty_plan", Detail: a.Name})
		}
		row.Narrowing = append(row.Narrowing, b.narrowing(v)...)
		if v.h.ExpectedServices > 0 {
			row.DeclaredNotVerified = append(row.DeclaredNotVerified, Note{Kind: "declared_not_verified", Source: v.h.ExpectedSource,
				Detail: "expected_services are compared only with database listeners in this version, and never lower a finding"})
		}
	}
	switch {
	case hosts == 0:
		row.Mark = "not_assessed"
		row.Reasons = append(row.Reasons, ReasonDetail{Reason: "not_declared"})
		return row
	case assessed && len(row.SubItems) > 0:
		row.Mark = "assessed"
	case some:
		row.Mark = "partial"
	default:
		row.Mark = "not_assessed"
	}
	row.Population = &Population{Kind: "hosts", InScope: hosts, Read: read}
	return row
}

// under reports whether path is prefix or inside it.
func under(path, prefix string) bool {
	prefix = strings.TrimSuffix(prefix, "/")
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}

// narrowing names each of the asset's narrowing entries and what it
// removed, so a narrowed run never reads as a clean one.
func (b *builder) narrowing(v *hostView) []Narrowing {
	var out []Narrowing
	for _, e := range v.h.Disabled {
		n := Narrowing{Entry: e.Source, Removed: []string{}}
		if _, ok := check.Lookup(e.Value, v.platform); ok {
			n.Removed = append(n.Removed, e.Value)
		}
		out = append(out, n)
	}
	// A read the operator's deny_paths refused names the path as
	// requested; the policy decided on its real path. Each denial goes to
	// the longest entry the requested path falls under, once, and one that
	// none accounts for (a symlink into a denied prefix) is counted under
	// deny_paths as a whole, never dropped.
	if len(v.h.DenyPaths) == 0 {
		return out
	}
	counts := make([]int, len(v.h.DenyPaths))
	unattributed := 0
	for _, o := range v.env.Observations {
		path, ok := strings.CutPrefix(o.Reason, policy.RuleConfigDeny+": ")
		if !ok {
			// A walk refused because a denied path lies inside its root: no
			// one entry accounts for it, so it counts under deny_paths as a
			// whole.
			if _, inside := strings.CutPrefix(o.Reason, policy.RuleDenyInside+": "); inside && o.ReasonCode == "path_denied" {
				unattributed++
			}
			continue
		}
		if o.ReasonCode != "path_denied" {
			continue
		}
		best := -1
		for i, e := range v.h.DenyPaths {
			hit := under(path, e.Value)
			for _, c := range policy.CanonicalForms(e.Value) {
				hit = hit || under(path, c)
			}
			if hit && (best < 0 || len(e.Value) > len(v.h.DenyPaths[best].Value)) {
				best = i
			}
		}
		if best < 0 {
			unattributed++
			continue
		}
		counts[best]++
	}
	for i, e := range v.h.DenyPaths {
		n := counts[i]
		out = append(out, Narrowing{Entry: e.Source, Removed: []string{}, DeniedReads: &n})
	}
	if unattributed > 0 {
		entry, _, _ := strings.Cut(v.h.DenyPaths[0].Source, "[")
		out = append(out, Narrowing{Entry: entry, Removed: []string{}, DeniedReads: &unattributed})
	}
	return out
}

func inventoryCoverageReason(a AssetInput) string {
	if a.Collector == "workspace" {
		return "unavailable:workspace_inventory"
	}
	return a.Reason
}

// unreadInventory is why a collector's controls went unjudged: its
// inventory-only limit when the inventory was read, else the asset's own
// reason, so an unread inventory is never called "inventory only".
func unreadInventory(a AssetInput, limit ReasonDetail) ReasonDetail {
	if a.InventoryRead || a.Reason == "" {
		return limit
	}
	return ReasonDetail{Reason: inventoryCoverageReason(a), Detail: a.Name}
}
