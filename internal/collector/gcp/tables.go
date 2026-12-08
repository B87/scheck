package gcp

import (
	"regexp"
	"slices"
	"strings"
)

// Versioned data the IAM rules read (docs/spec/gcp-collector.md, "Shared
// rules", "Versioned data"). A change to a table changes its version, and a
// persisted judgment resting on the old one no longer stands.

// ServiceAgentsVersion versions serviceAgents.
const ServiceAgentsVersion = "gcp-service-agents:2026-12-08"

// serviceAgents are the member patterns of Google-managed service agents,
// which never fire a rule about the company's own accounts. The default
// compute account (<n>-compute@developer.gserviceaccount.com), the App
// Engine default (<project>@appspot.gserviceaccount.com) and the legacy
// <n>@cloudbuild.gserviceaccount.com are the customer's and are not here.
var serviceAgents = []*regexp.Regexp{
	regexp.MustCompile(`^service-(org-|folder-)?[0-9]+@gcp-sa-[a-z0-9-]+\.iam\.gserviceaccount\.com$`),
	regexp.MustCompile(`^[0-9]+@cloudservices\.gserviceaccount\.com$`),
	regexp.MustCompile(`^service-[0-9]+@compute-system\.iam\.gserviceaccount\.com$`),
	regexp.MustCompile(`^service-[0-9]+@container-engine-robot\.iam\.gserviceaccount\.com$`),
	regexp.MustCompile(`^service-[0-9]+@containerregistry\.iam\.gserviceaccount\.com$`),
	regexp.MustCompile(`^service-[0-9]+@serverless-robot-prod\.iam\.gserviceaccount\.com$`),
	regexp.MustCompile(`^service-[0-9]+@dataflow-service-producer-prod\.iam\.gserviceaccount\.com$`),
	regexp.MustCompile(`^service-[0-9]+@dataproc-accounts\.iam\.gserviceaccount\.com$`),
	regexp.MustCompile(`^service-[0-9]+@cloudcomposer-accounts\.iam\.gserviceaccount\.com$`),
	regexp.MustCompile(`^service-[0-9]+@gae-api-prod\.google\.com\.iam\.gserviceaccount\.com$`),
	regexp.MustCompile(`^service-[0-9]+@firebase-rules\.iam\.gserviceaccount\.com$`),
}

// serviceAgent says an email is a Google-managed service agent's.
func serviceAgent(email string) bool {
	for _, re := range serviceAgents {
		if re.MatchString(email) {
			return true
		}
	}
	return false
}

// PrivilegedRolesVersion versions controlRoles and the predefined-admin
// pattern.
const PrivilegedRolesVersion = "gcp-privileged-roles:2026-12-08"

// controlRoles give control of the project or its credentials. Custom
// roles are never in it: their permissions are not read.
var controlRoles = []string{
	"roles/owner", "roles/editor",
	"roles/resourcemanager.projectIamAdmin", "roles/resourcemanager.folderAdmin", "roles/resourcemanager.folderIamAdmin",
	"roles/resourcemanager.organizationAdmin",
	"roles/iam.securityAdmin", "roles/iam.roleAdmin", "roles/iam.serviceAccountAdmin", "roles/iam.serviceAccountKeyAdmin",
	"roles/iam.serviceAccountTokenCreator", "roles/iam.workloadIdentityPoolAdmin",
	"roles/secretmanager.secretAccessor", "roles/secretmanager.admin",
}

// predefinedAdmin is a predefined role whose name is admin or ends in
// Admin: roles/<service>.<name>.
var predefinedAdmin = regexp.MustCompile(`^roles/[a-z][a-zA-Z0-9]*\.(admin|[a-zA-Z0-9]*Admin)$`)

// control says a role is in PrivilegedRolesVersion's control list.
func control(role string) bool {
	if slices.Contains(controlRoles, role) {
		return true
	}
	return predefinedAdmin.MatchString(role)
}

// predefined says a role is one of Google's, roles/…; a custom role is
// projects/…/roles/… or organizations/…/roles/….
func predefined(role string) bool { return strings.HasPrefix(role, "roles/") }

// ConsumerDomainsVersion versions consumerDomains.
const ConsumerDomainsVersion = "gcp-consumer-domains:2026-12-08"

// consumerDomains are personal Google account domains.
var consumerDomains = []string{"gmail.com", "googlemail.com"}

func consumer(address string) bool {
	_, domain, ok := strings.Cut(address, "@")
	if !ok {
		return false
	}
	return slices.Contains(consumerDomains, domain)
}

// roleWords say what a role allows, in the readout's words; a role not here
// is "a role whose access was not recognized".
var roleWords = map[string]string{
	"roles/owner":                           "Owner: change every setting and every permission, and delete data",
	"roles/editor":                          "Editor: create, change and delete almost every resource and read most data",
	"roles/viewer":                          "Viewer: see every resource and read most configuration",
	"roles/browser":                         "Browser: see the projects and folders",
	"roles/run.invoker":                     "Cloud Run Invoker: call every Cloud Run service",
	"roles/cloudfunctions.invoker":          "Cloud Functions Invoker: call every Cloud Function",
	"roles/iam.serviceAccountUser":          "Service Account User: act as the project's service accounts",
	"roles/storage.objectViewer":            "Storage Object Viewer: read objects in every bucket",
	"roles/iam.securityReviewer":            "Security Reviewer: read every permission",
	"roles/resourcemanager.projectIamAdmin": "Project IAM Admin: change who has access",
}

// roleText is a role as the excerpt names it.
func roleText(role string) string {
	if w, ok := roleWords[role]; ok {
		return role + " (" + w + ")"
	}
	if !predefined(role) {
		return role + " (a custom role: what this role allows was not recognized)"
	}
	return role + " (what this role allows was not recognized)"
}

// absentMeans is the recognized-absence table: a field Google omits when
// false or empty, pinned with its document (docs/spec/gcp-collector.md,
// "Recognized absence is a table, not a JSON default"). Every field not
// here is unknown when absent. A service account's and a key's disabled
// are false when absent: Google's JSON encoding follows the proto3 JSON
// mapping, which leaves out a field holding its default value (false for
// a bool); decided 2026-12-08, still to confirm in the live test.
var absentMeans = map[string]bool{
	"service_account.disabled": true,
	"key.disabled":             true,
}
