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
	// The IAM reads of step 2: each level's policy, read by the reviewed
	// getIamPolicy POST, a project's service accounts and one account's
	// user-managed keys.
	OpProjectIAM         = "gcp.project_iam"
	OpFolderIAM          = "gcp.folder_iam"
	OpOrganizationIAM    = "gcp.organization_iam"
	OpServiceAccounts    = "gcp.service_accounts"
	OpServiceAccountKeys = "gcp.service_account_keys"
	// The network and database reads of step 3: a project's firewall
	// rules, its instances and forwarding rules across zones and regions,
	// and its Cloud SQL instances.
	OpFirewalls       = "gcp.firewalls"
	OpInstances       = "gcp.instances"
	OpForwardingRules = "gcp.forwarding_rules"
	OpSQLInstances    = "gcp.sql_instances"

	resourceManager = "https://cloudresourcemanager.googleapis.com/v3"
	iam             = "https://iam.googleapis.com/v1"
	compute         = "https://compute.googleapis.com/compute/v1/projects/{project}"
	sqladmin        = "https://sqladmin.googleapis.com/v1/projects/{project}"
	subjectProject  = "cloud:gcp:{project}"
	subjectOrg      = "cloud:gcp:organizations/{organization}"
	// maxPages is each list's page cap (docs/spec/gcp-collector.md,
	// "Roots and binding", "Limits"). No pageSize is sent: its maximum is
	// unconfirmed, so Google's default applies.
	maxPages = 10
)

// policyKeep are a policy's kept fields: the bindings, their conditions'
// expressions and the audit configuration; never a condition's title or
// description, which are free text (docs/spec/gcp-collector.md, "Reads and
// projections").
var policyKeep = []string{"bindings.role", "bindings.members", "bindings.condition.expression",
	"auditConfigs.service", "auditConfigs.auditLogConfigs.logType", "auditConfigs.auditLogConfigs.exemptedMembers"}

// Ops are the collector's reads: the two root binds and the hierarchy walk
// (step 1), the policies, service accounts and keys (step 2), and the
// firewall rules, instances, forwarding rules and Cloud SQL instances
// (step 3)
// (docs/spec/gcp-collector.md, "Reads and projections"). The gate sets the
// projection: kept fields are the only ones that reach redaction.
var Ops = []gate.Op{
	read(OpRootProject, "/projects/{project}", subjectProject, []gate.Param{{Name: "project", Type: gate.GCPProject}}, []string{"name", "projectId", "parent", "state"}),
	read(OpRootOrganization, "/organizations/{organization}", subjectOrg, []gate.Param{{Name: "organization", Type: gate.GCPOrganization}}, []string{"name", "state"}),
	walk(OpProjects, "projects", gate.KindProject, []string{"name", "projectId", "parent", "state"}),
	walk(OpFolders, "folders", gate.KindOther, []string{"name", "parent", "state"}),
	policyRead(OpProjectIAM, "/projects/{project}:getIamPolicy", subjectProject, []gate.Param{{Name: "project", Type: gate.GCPProject}}),
	policyRead(OpFolderIAM, "/folders/{folder}:getIamPolicy", subjectOrg, []gate.Param{{Name: "organization", Type: gate.GCPOrganization}, {Name: "folder", Type: gate.GCPFolder}}),
	policyRead(OpOrganizationIAM, "/organizations/{organization}:getIamPolicy", subjectOrg, []gate.Param{{Name: "organization", Type: gate.GCPOrganization}}),
	accounts(),
	keys(),
	projectList(OpFirewalls, compute+"/global/firewalls?maxResults=500&pageToken={page_token}", "", "", firewallKeep),
	projectList(OpInstances, compute+"/aggregated/instances?maxResults=100&returnPartialSuccess=true&pageToken={page_token}", "instances", "unreachables", instanceKeep),
	projectList(OpForwardingRules, compute+"/aggregated/forwardingRules?maxResults=500&returnPartialSuccess=true&pageToken={page_token}", "forwardingRules", "unreachables", forwardingKeep),
	projectList(OpSQLInstances, sqladmin+"/instances?pageToken={page_token}", "", "warnings", sqlKeep),
}

// The kept fields of the step 3 reads (docs/spec/gcp-collector.md, "Reads
// and projections"): what the firewall and Cloud SQL rules read, and
// nothing else. An instance's metadata, labels, disks and internal
// addresses, a rule's description, and a database's addresses, users,
// flags and labels never reach redaction.
var (
	firewallKeep = []string{"name", "network", "direction", "priority", "disabled", "sourceRanges", "sourceTags", "sourceServiceAccounts",
		"targetTags", "targetServiceAccounts", "destinationRanges", "allowed.IPProtocol", "allowed.ports", "denied.IPProtocol", "denied.ports"}
	instanceKeep = []string{"name", "zone", "status", "tags.items", "networkInterfaces.network", "networkInterfaces.accessConfigs.natIP",
		"networkInterfaces.accessConfigs.type", "networkInterfaces.ipv6AccessConfigs.externalIpv6",
		"networkInterfaces.ipv6AccessConfigs.type", "serviceAccounts.email", "serviceAccounts.scopes"}
	forwardingKeep = []string{"name", "loadBalancingScheme", "IPProtocol", "portRange", "ports", "allPorts"}
	sqlKeep        = []string{"name", "instanceType", "settings.ipConfiguration.ipv4Enabled", "settings.ipConfiguration.authorizedNetworks.value",
		"settings.ipConfiguration.sslMode", "settings.ipConfiguration.requireSsl", "settings.ipConfiguration.privateNetwork",
		"settings.backupConfiguration.enabled", "settings.backupConfiguration.pointInTimeRecoveryEnabled", "settings.deletionProtectionEnabled"}
)

// projectList is one project's Compute or Cloud SQL list, paged by
// pageToken. An aggregated list names the array each scope holds, and a
// list the provider may answer in part names its warnings field: the gate
// marks such a page incomplete (docs/spec/gcp-collector.md, "Pages").
func projectList(id, url, scoped, warnings string, keep []string) gate.Op {
	op := read(id, "", subjectProject, []gate.Param{{Name: "project", Type: gate.GCPProject}, {Name: "page_token", Type: gate.Cursor, Optional: true}}, keep)
	op.URL = url
	op.List = &gate.List{Items: "items", Kind: gate.KindOther, Scoped: scoped, Warnings: warnings, Next: &gate.Pages{Param: "page_token", Field: "nextPageToken"}, MaxPages: maxPages}
	return op
}

// policyRead reads one level's IAM policy with the reviewed getIamPolicy POST:
// the gate sends the class's literal body, asking for version 3 so that
// conditional bindings are returned (docs/spec/gcp-collector.md,
// "Boundary").
func policyRead(id, path, subject string, params []gate.Param) gate.Op {
	op := read(id, path, subject, params, policyKeep)
	op.Method, op.Post = gate.POST, gate.GetIAMPolicy
	return op
}

// accounts lists a project's service accounts; each kept email admits that
// account's key list in the gate.
func accounts() gate.Op {
	op := read(OpServiceAccounts, "", subjectProject, []gate.Param{{Name: "project", Type: gate.GCPProject}, {Name: "page_token", Type: gate.Cursor, Optional: true}}, []string{"email", "disabled"})
	op.URL = iam + "/projects/{project}/serviceAccounts?pageSize=100&pageToken={page_token}"
	op.List = &gate.List{Items: "accounts", Kind: gate.KindOther, Next: &gate.Pages{Param: "page_token", Field: "nextPageToken"}, MaxPages: maxPages}
	return op
}

// keys lists one account's user-managed keys, in one response; a key's
// private material is never kept (it is in no list response).
func keys() gate.Op {
	op := read(OpServiceAccountKeys, "", subjectProject, []gate.Param{{Name: "project", Type: gate.GCPProject}, {Name: "service_account", Type: gate.GCPServiceAccount}},
		[]string{"name", "keyType", "keyOrigin", "validAfterTime", "validBeforeTime", "disabled"})
	op.URL = iam + "/projects/{project}/serviceAccounts/{service_account}/keys?keyTypes=USER_MANAGED"
	op.List = &gate.List{Items: "keys", Kind: gate.KindOther}
	return op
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
