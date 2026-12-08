// Package gcp declares the Google Cloud read surface and reads a cloud
// root's inventory through the scope gate. Only the gate holds credentials,
// binds the root, admits projects or sends requests
// (docs/spec/gcp-collector.md, "Boundary").
package gcp

import "github.com/b87/scheck/internal/engagement/gate"

const (
	OpRootProject      = "gcp.root_project"
	OpRootOrganization = "gcp.root_organization"
	OpProjects         = "gcp.projects"
	OpFolders          = "gcp.folders"

	resourceManager = "https://cloudresourcemanager.googleapis.com/v3"
	subjectProject  = "cloud:gcp:{project}"
	subjectOrg      = "cloud:gcp:organizations/{organization}"
	// maxPages is each list's page cap (docs/spec/gcp-collector.md,
	// "Roots and binding", "Limits"). No pageSize is sent: its maximum is
	// unconfirmed, so Google's default applies.
	maxPages = 10
)

// Ops are step 1's reads: the two root binds and the hierarchy walk
// (docs/spec/gcp-collector.md, "Reads and projections"). The gate sets the
// projection: kept fields are the only ones that reach redaction.
var Ops = []gate.Op{
	read(OpRootProject, "/projects/{project}", subjectProject, []gate.Param{{Name: "project", Type: gate.GCPProject}}, []string{"name", "projectId", "parent", "state"}),
	read(OpRootOrganization, "/organizations/{organization}", subjectOrg, []gate.Param{{Name: "organization", Type: gate.GCPOrganization}}, []string{"name", "state"}),
	walk(OpProjects, "projects", gate.KindProject, []string{"name", "projectId", "parent", "state"}),
	walk(OpFolders, "folders", gate.KindOther, []string{"name", "parent", "state"}),
}

func read(id, path, subject string, params []gate.Param, keep []string) gate.Op {
	return gate.Op{ID: id, Provider: "gcp", Method: gate.GET, URL: resourceManager + path, Subject: subject, Params: params,
		Level: gate.Observe, Auth: gate.GCPADC, Accept: []string{"application/json"}, Keep: keep, MaxBytes: 1 << 20}
}

// walk lists one parent's direct children of a kind. A project is
// excludable by its projectId; the gate drops an excluded one before
// storage and never admits it afterwards (docs/spec/gcp-collector.md,
// "Roots and binding").
func walk(id, items string, kind gate.Kind, keep []string) gate.Op {
	op := read(id, "/"+items+"?parent={parent}&pageToken={page_token}", subjectOrg, []gate.Param{
		{Name: "organization", Type: gate.GCPOrganization}, {Name: "parent", Type: gate.GCPParent}, {Name: "page_token", Type: gate.Cursor, Optional: true},
	}, keep)
	op.List = &gate.List{Items: items, Kind: kind, Next: &gate.Pages{Param: "page_token", Field: "nextPageToken"}, MaxPages: maxPages}
	if kind == gate.KindProject {
		op.List.ExcludeKey, op.List.Subject = "projectId", "cloud:gcp:{key}"
	}
	return op
}
