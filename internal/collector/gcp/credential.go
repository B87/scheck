package gcp

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/b87/scheck/internal/engagement/gate"
)

// The credential check (docs/spec/gcp-collector.md, "The credential
// check"): testIamPermissions with the gate's literal list of write
// permissions, sent in Recon once for each project the run reads. Its
// answer is an unranked run note, never a finding: no severity, no
// acceptance, no part of the ranking, the coverage or the exit code.

// The credential check's outcomes, per project and combined as the worst.
const (
	CredentialBeyondReads  = "beyond_reads"
	CredentialNoneObserved = "none_observed"
	CredentialUnknown      = "unknown"
)

// credentialProjects caps how many projects are tested: the first in
// Plan's order, the number below which a root has no project cap
// ("Roots and binding", "Limits"). A project past it is not tested, and
// the combined outcome can then be no better than unknown.
const credentialProjects = 100

// dataPermissions are the listed permissions that read data, which the
// warning names in a sentence of their own.
var dataPermissions = []string{"storage.objects.get", "secretmanager.versions.access"}

// CredentialRead is one project's check: the permissions of the list the
// answer says the credential holds, and the outcome.
type CredentialRead struct {
	Project string   `json:"project"`
	Read    Read     `json:"read"`
	Held    []string `json:"held,omitempty"`
	Outcome string   `json:"outcome"`
}

// CredentialCheck is the root's credential check: the list's version, each
// project tested, and the selected projects that were not.
type CredentialCheck struct {
	Version   string           `json:"version"`
	Projects  []CredentialRead `json:"projects"`
	NotTested []string         `json:"not_tested,omitempty"`
}

// Outcome is the worst of the projects': beyond_reads if any, else unknown
// if any (a project not tested included), else none_observed.
func (c *CredentialCheck) Outcome() string {
	if c == nil || len(c.Projects) == 0 {
		return CredentialUnknown
	}
	out := CredentialNoneObserved
	if len(c.NotTested) > 0 {
		out = CredentialUnknown
	}
	for _, p := range c.Projects {
		switch p.Outcome {
		case CredentialBeyondReads:
			return CredentialBeyondReads
		case CredentialUnknown:
			out = CredentialUnknown
		}
	}
	return out
}

// CheckCredential sends the credential check for the root's projects in
// Plan's order (sel), after the bind and, under an organization, after the
// walk: the gate admits a project only from the walk read whole. It counts
// against RequestBudget, and gives no verdict.
func CheckCredential(ctx context.Context, g Sender, t Target, e Evidence, sel ProjectSelection) Evidence {
	c := &CredentialCheck{Version: gate.CredentialPermissionsVersion, Projects: []CredentialRead{}}
	e.Credential = c
	if !e.Binding.Bound() {
		return e
	}
	left := RequestBudget - e.spent()
	org := e.Binding.Organization != ""
	for i, sp := range sel.Order {
		if i >= credentialProjects || left <= 0 {
			for _, rest := range sel.Order[i:] {
				c.NotTested = append(c.NotTested, rest.ID)
			}
			break
		}
		req := gate.Request{Op: OpCredentialTest, Asset: t.Asset, Stage: t.Stage}
		if org {
			req.Params = map[string]string{"project": sp.ID}
		}
		res := g.Send(ctx, req)
		if res.Sent {
			left--
		}
		cr := credentialRead(sp.ID, readOf(OpCredentialTest, "", res), res)
		c.Projects = append(c.Projects, cr)
		if stop(cr.Read) {
			// Every later read would end alike.
			for _, rest := range sel.Order[i+1:] {
				c.NotTested = append(c.NotTested, rest.ID)
			}
			break
		}
	}
	return e
}

// credentialRead reads one answer strictly. An absent permissions array is
// none held, as Google leaves out an empty list; null, another shape, a
// name not on the list, a redaction or a cut body is unknown. Only names
// on the gate's literal list are ever kept: a string the target returned
// is never printed.
func credentialRead(project string, read Read, res gate.Result) CredentialRead {
	out := CredentialRead{Project: project, Read: read, Outcome: CredentialUnknown}
	if !res.OK() || res.Response == nil || res.Response.Status != 200 || res.Response.Truncated || len(res.Response.Redactions) > 0 {
		return out
	}
	var doc map[string]json.RawMessage
	if json.Unmarshal(res.Response.Body, &doc) != nil || doc == nil {
		return out
	}
	listed := gate.CredentialPermissions()
	held := []string{}
	if raw, present := doc["permissions"]; present {
		var names []string
		if string(raw) == "null" || json.Unmarshal(raw, &names) != nil {
			return out
		}
		for _, n := range names {
			i := slices.Index(listed, n)
			if i < 0 {
				return out
			}
			held = append(held, listed[i])
		}
	}
	slices.SortFunc(held, func(a, b string) int { return slices.Index(listed, a) - slices.Index(listed, b) })
	held = slices.Compact(held)
	out.Outcome = CredentialNoneObserved
	if len(held) > 0 {
		out.Held, out.Outcome = held, CredentialBeyondReads
	}
	return out
}

// CredentialNote words the check for the report's header, as GitHub's
// is: gcp_credential_warning when the credential holds a listed
// permission, else gcp_credential. It never says the credential cannot
// change anything: a failed call is "not determined", and none observed
// is only about the list.
func CredentialNote(e Evidence, asset string) Note {
	c := e.Credential
	n := len(gate.CredentialPermissions())
	const sent = "scheck sent only its declared reads."
	advice := " Use a dedicated credential holding only Security Reviewer and Browser on the root, and delete any key made for this assessment when it ends."
	switch c.Outcome() {
	case CredentialBeyondReads:
		var parts, data []string
		for _, p := range c.Projects {
			if p.Outcome != CredentialBeyondReads {
				continue
			}
			parts = append(parts, p.Project+": "+strings.Join(p.Held, ", "))
			if slices.ContainsFunc(p.Held, func(h string) bool { return slices.Contains(dataPermissions, h) }) {
				data = append(data, p.Project)
			}
		}
		detail := "Google Cloud assessment credential: Google says it holds permissions beyond what scheck needs (" + strings.Join(parts, "; ") + "). " +
			sent + " Permissions beyond the " + fmt.Sprint(n) + " on scheck's list (" + gate.CredentialPermissionsVersion + ") were not tested."
		// Said only of the projects whose own answer held a data-read
		// permission: another project's answer says nothing of these.
		if len(data) > 0 {
			detail += " In " + strings.Join(data, ", ") + " this credential can read the data in buckets or secrets; scheck did not."
		}
		return Note{Kind: "gcp_credential_warning", Source: asset, Detail: detail + advice}
	case CredentialNoneObserved:
		return Note{Kind: "gcp_credential", Source: asset, Detail: "Google Cloud assessment credential: none of the " + fmt.Sprint(n) +
			" write and data-read permissions scheck tested (" + gate.CredentialPermissionsVersion + ") came back on " + projectsWord(c.Projects) + ". " +
			"This does not show that it can change nothing: permissions beyond that list were not tested. " + sent}
	}
	why := "the check was not made"
	if c != nil {
		for _, p := range c.Projects {
			if p.Outcome == CredentialUnknown {
				why = p.Project + ": the check was not answered"
				if r := firstNonEmpty(p.Read.Reason, p.Read.Decision); r != "" && r != "sent" {
					why += " (" + r + ")"
				} else if p.Read.Status == 200 {
					why = p.Project + ": Google's answer was not recognized"
				}
				break
			}
		}
		if why == "the check was not made" && len(c.NotTested) > 0 {
			why = fmt.Sprintf("%s not tested", plural(len(c.NotTested), "project"))
		}
	}
	return Note{Kind: "gcp_credential", Source: asset, Detail: "Google Cloud assessment credential: whether it can change anything was not determined (" + why + "). " + sent + advice}
}

// projectsWord names the projects tested: one by id, several by count.
func projectsWord(ps []CredentialRead) string {
	if len(ps) == 1 {
		return ps[0].Project
	}
	ids := make([]string, len(ps))
	for i, p := range ps {
		ids[i] = p.Project
	}
	if len(ids) <= 10 {
		return strings.Join(ids, ", ")
	}
	return plural(len(ids), "project")
}

// QuotaNote words a declared quota_project under an organization root: the
// gate charges a read to it only once the walk returned it active, so the
// organization's own read and the walk's pages before that one are never
// charged to it, the walk's later pages are, and a project the walk did not
// return is never charged at all (docs/spec/gcp-collector.md, "As built in
// step 5"). A project root's quota project is the root itself, which its
// bind already carries.
func QuotaNote(e Evidence, asset, quota string) (Note, bool) {
	if quota == "" || e.Binding.Organization == "" || !e.Binding.Bound() {
		return Note{}, false
	}
	i := slices.IndexFunc(e.Projects.Items, func(p Project) bool { return p.ID == quota })
	if i >= 0 && e.Projects.Items[i].State == "ACTIVE" {
		return Note{Kind: "gcp_inventory", Source: asset, Detail: "Reads were charged to quota_project " + quota + " from the moment the organization's walk returned it, the walk's later pages included; the organization's own read, and the walk's pages before that, were not."}, true
	}
	return Note{Kind: "gcp_inventory", Source: asset, Detail: "quota_project " + quota + " was not returned active by the organization's walk, so no read was charged to it."}, true
}
