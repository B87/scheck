package gcp

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/b87/scheck/internal/ports"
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

// objectDeleteRoles are PrivilegedRolesVersion's object_delete list: roles
// that hold storage.objects.delete on a bucket, read for
// gcp.backup_bucket_unprotected's raise (docs/spec/gcp-collector.md,
// "Versioned data").
var objectDeleteRoles = []string{"roles/storage.objectAdmin", "roles/storage.objectUser", "roles/storage.admin",
	"roles/storage.legacyBucketWriter", "roles/storage.legacyBucketOwner", "roles/editor", "roles/owner"}

func objectDelete(role string) bool { return slices.Contains(objectDeleteRoles, role) }

// BucketRolesVersion versions bucketRoleWords, the bucket-role table, and
// nonObjectRoles.
const BucketRolesVersion = "gcp-bucket-roles:2026-12-08.2"

// bucketRoleWords say what a storage role allows on a bucket, for the
// public-bucket excerpt; a role not here is "what this role allows was not
// recognized".
var bucketRoleWords = map[string]string{
	"roles/storage.objectViewer":       "list object names and read objects",
	"roles/storage.legacyObjectReader": "read objects whose names are known",
	"roles/storage.legacyBucketReader": "list object names",
	"roles/storage.objectCreator":      "write objects",
	"roles/storage.objectUser":         "list object names, read, write and delete objects",
	"roles/storage.objectAdmin":        "list object names, read, write and delete objects",
	"roles/storage.admin":              "read, write and delete objects and change the bucket's permissions",
	"roles/storage.legacyBucketWriter": "list object names, write and delete objects",
	"roles/storage.legacyBucketOwner":  "list object names, write and delete objects and change the bucket's permissions",
	"roles/storage.legacyObjectOwner":  "read objects and change who can read them",
}

// nonObjectRoles are predefined roles that give no access to objects in
// buckets: a public grant of one on a project, folder or organization does
// not make a bucket below it public. A public grant on a level above of a
// role in neither table (a basic role, a custom role, any other) is not
// recognized as reaching objects or not, and gcp.bucket_public abstains on
// it (docs/spec/gcp-collector.md, "Public resources").
var nonObjectRoles = []string{"roles/run.invoker", "roles/cloudfunctions.invoker", "roles/browser", "roles/iam.securityReviewer"}

// bucketRoleText is a role on a bucket as the excerpt names it.
func bucketRoleText(role string) string {
	if w, ok := bucketRoleWords[role]; ok {
		return role + " (" + w + ")"
	}
	return role + " (what this role allows was not recognized)"
}

// absentMeans is the recognized-absence table: a field Google omits when
// false or empty, pinned with its document (docs/spec/gcp-collector.md,
// "Recognized absence is a table, not a JSON default"). Every field not
// here is unknown when absent. Each row follows Google's proto3 JSON
// mapping, which leaves out a field holding its default value (false, an
// empty message): a service account's and a key's disabled, a bucket's
// versioning and retentionPolicy, and a log sink's and exclusion's
// disabled (decided 2026-12-08, each still to confirm in the live test).
// A present value of another shape is not absence: it stays unknown. A
// sink's or exclusion's missing filter is not here: on a sink it means
// every log, a semantic default, not a false one.
var absentMeans = map[string]bool{
	"service_account.disabled": true,
	"key.disabled":             true,
	"bucket.versioning":        true,
	"bucket.retention_policy":  true,
	"sink.disabled":            true,
	"exclusion.disabled":       true,
}

// PortsVersion versions the firewall rules' port tables and source breadth
// (docs/spec/gcp-collector.md, "Shared rules", "Versioned data"): SSH and
// the breadth threshold are the collector's own; the administration and
// database ports are the shared table's (internal/ports), whose version it
// carries, so a port added for the host rules is added here too.
const PortsVersion = "gcp-ports:2026-12-08:" + ports.Version

// breadthMax is the source breadth threshold: a range of /8 or shorter is
// the whole internet for the firewall and authorized-network rules.
const breadthMax = 8

// portService is one service a firewall rule may open: its name as a
// finding prints it, its protocol and ports, and whether it has no
// sign-in by default.
type portService struct {
	name, proto     string
	ports           []int
	unauthenticated bool
}

// adminServices are the administration ports: SSH, then the shared
// table's remote-administration services that have a fixed port (Jupyter
// has none, so no firewall rule names it).
func adminServices() []portService {
	out := []portService{{name: "SSH", proto: "tcp", ports: []int{22}}}
	for _, s := range ports.Admin() {
		if len(s.Ports) > 0 {
			out = append(out, portService{name: s.Name, proto: s.Proto, ports: s.Ports, unauthenticated: s.Unauthenticated})
		}
	}
	return out
}

// databaseServices are the shared table's database ports.
func databaseServices() []portService {
	var out []portService
	for _, s := range ports.Databases() {
		out = append(out, portService{name: s.Name, proto: s.Proto, ports: s.Ports, unauthenticated: s.Unauthenticated})
	}
	return out
}

// notInternet are address ranges a packet from the internet never carries
// as its source: a range wholly inside one is not "the whole internet",
// however short its prefix.
var notInternet = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("::1/128"),
}

// sourceRange reads a range as Google writes it (an address or a prefix);
// ok is false for anything else.
func sourceRange(s string) (netip.Prefix, bool) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), true
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	return netip.Prefix{}, false
}

// wideRange says a range is the whole internet by PortsVersion: a prefix
// of breadthMax bits or shorter, not wholly inside private or reserved
// space.
func wideRange(p netip.Prefix) bool {
	if p.Bits() > breadthMax {
		return false
	}
	for _, n := range notInternet {
		if n.Addr().Is4() == p.Addr().Is4() && n.Bits() <= p.Bits() && n.Contains(p.Addr()) {
			return false
		}
	}
	return true
}
