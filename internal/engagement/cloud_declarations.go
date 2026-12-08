package engagement

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// The engagement file's declarations about Google Cloud (G1 step 5,
// docs/spec/engagement.md, "Cloud resources"): a resource declared public
// on purpose, an accepted risk's cloud subject, and a cloud root's quota
// project. Each is checked here, at intake, before any target is
// contacted; a value scheck cannot parse, or one outside scope, exits 3.

var (
	// gcpFolderOrOrg is a level above a project as a subject writes it,
	// after gcp:: folders/<n> or organizations/<n>.
	gcpFolderOrOrg = regexp.MustCompile(`^(folders|organizations)/[0-9]{1,20}$`)
	// gcpService is an audit configuration's service as Google writes it.
	gcpService = regexp.MustCompile(`^(allServices|[a-z0-9][a-z0-9.-]{0,252}[a-z0-9])$`)
	// gcpLogName is a sink exclusion's or a project exclusion's name.
	gcpLogName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}$`)
)

// cloudLevel parses a level, "gcp:<project>", "gcp:folders/<n>" or
// "gcp:organizations/<n>": the project, or "" with above set for the other
// two.
func cloudLevel(s string) (project string, above bool, err error) {
	rest, ok := strings.CutPrefix(s, ProviderGCP+":")
	switch {
	case !ok:
		return "", false, fmt.Errorf("%q: a level is gcp:<project-id>, gcp:folders/<number> or gcp:organizations/<number>", s)
	case gcpProject.MatchString(rest):
		return rest, false, nil
	case gcpFolderOrOrg.MatchString(rest):
		return "", true, nil
	}
	return "", false, fmt.Errorf("%q: a level is gcp:<project-id>, gcp:folders/<number> or gcp:organizations/<number>", s)
}

// cloudMember parses a member as a subject writes it: the type prefix as
// Google writes it and a lowercased address. Only the four types whose
// address scheme can name are taken; a member scheck keeps verbatim (a
// principal set, a deleted account) cannot be named, so it cannot be
// accepted by subject.
func cloudMember(s string, types ...string) error {
	kind, address, ok := strings.Cut(s, ":")
	switch {
	case !ok || !slices.Contains(types, kind):
		return fmt.Errorf("%q is not a member scheck can name: write %s:<address>", s, strings.Join(types, ":, ")+":")
	case address != strings.ToLower(address):
		return fmt.Errorf("%q: write the address in lowercase, as the report does", s)
	case kind == "domain":
		if parseDomainErr(address) != nil {
			return fmt.Errorf("%q: %q is not a domain", s, address)
		}
	case !isAddress(address):
		return fmt.Errorf("%q: %q is not an address", s, address)
	}
	return nil
}

// exemptedMember is an audit exemption's member as the report prints it:
// one of the four typed members, checked as cloudMember does, or any other
// member Google returned, kept verbatim (allUsers, a deleted account), as
// long as it holds no "/" or space, so the subject still parses as one.
func exemptedMember(s string) error {
	kind, _, _ := strings.Cut(s, ":")
	switch {
	case slices.Contains([]string{"user", "group", "serviceAccount", "domain"}, kind):
		return cloudMember(s, "user", "group", "serviceAccount", "domain")
	case s == "" || strings.ContainsAny(s, "/ \t"):
		return fmt.Errorf("%q is not a member as the report prints it", s)
	}
	return nil
}

func parseDomainErr(d string) error {
	_, err := parseDomain(d)
	return err
}

// parseCloudSubject parses an accepted risk's subject of one of the GCP
// subject kinds (docs/spec/gcp-collector.md, "Rules", "Subjects"). It
// returns the project the subject is in, or above for a folder or
// organization level.
func parseCloudSubject(kind, s string) (project string, above bool, err error) {
	switch kind {
	case "cloud_level":
		return cloudLevel(s)
	case "cloud_member":
		level, member, ok := strings.Cut(s, "/members/")
		if !ok {
			return "", false, fmt.Errorf("%q: write <level>/members/serviceAccount:<address>, for example gcp:example-prod/members/serviceAccount:deploy@example-prod.iam.gserviceaccount.com", s)
		}
		if project, above, err = cloudLevel(level); err != nil {
			return "", false, err
		}
		return project, above, cloudMember(member, "serviceAccount")
	case "audit_exemption":
		level, rest, ok := strings.Cut(s, "/auditConfigs/")
		service, member, ok2 := strings.Cut(rest, "/")
		if !ok || !ok2 {
			return "", false, fmt.Errorf("%q: write <level>/auditConfigs/<service>/<member>, for example gcp:example-prod/auditConfigs/allServices/serviceAccount:backup@example-prod.iam.gserviceaccount.com", s)
		}
		if project, above, err = cloudLevel(level); err != nil {
			return "", false, err
		}
		if !gcpService.MatchString(service) {
			return "", false, fmt.Errorf("%q: %q is not a service as Google writes it (allServices, storage.googleapis.com)", s, service)
		}
		return project, above, exemptedMember(member)
	case "log_route":
		return logRoute(s)
	case "bucket", "sql_instance", "firewall", "service_account":
		locatorKind := map[string]string{"bucket": "buckets", "sql_instance": "sql", "firewall": "firewalls", "service_account": "serviceAccounts"}[kind]
		c, err := parseCloudResource(s, locatorKind)
		if err != nil {
			return "", false, err
		}
		switch {
		case kind == "service_account" && (c.Name != strings.ToLower(c.Name) || !isAddress(c.Name)):
			return "", false, fmt.Errorf("%q: %q is not a service account's address in lowercase", s, c.Name)
		case kind == "firewall" && !firewallName.MatchString(c.Name):
			return "", false, fmt.Errorf("%q: %q is not a firewall rule's name", s, c.Name)
		}
		return c.Project, false, nil
	}
	return "", false, errors.New("not a cloud subject kind")
}

// firewallName is a VPC firewall rule's name (RFC 1035, as Google requires).
var firewallName = regexp.MustCompile(`^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`)

// logRoute parses gcp:<project>/sinks/_default,
// gcp:<project>/sinks/_default/exclusions/<name> or
// gcp:<project>/exclusions/<name>.
func logRoute(s string) (string, bool, error) {
	bad := fmt.Errorf("%q: write gcp:<project-id>/sinks/_default, gcp:<project-id>/sinks/_default/exclusions/<name> or gcp:<project-id>/exclusions/<name>", s)
	rest, ok := strings.CutPrefix(s, ProviderGCP+":")
	if !ok {
		return "", false, bad
	}
	project, route, _ := strings.Cut(rest, "/")
	if !gcpProject.MatchString(project) {
		return "", false, bad
	}
	switch parts := strings.Split(route, "/"); {
	case route == "sinks/_default":
	case len(parts) == 4 && parts[0] == "sinks" && parts[1] == "_default" && parts[2] == "exclusions" && gcpLogName.MatchString(parts[3]):
	case len(parts) == 2 && parts[0] == "exclusions" && gcpLogName.MatchString(parts[1]):
	default:
		return "", false, bad
	}
	return project, false, nil
}

// cloudSubjectKinds is every subject kind parseCloudSubject reads.
var cloudSubjectKinds = []string{"cloud_level", "cloud_member", "audit_exemption", "log_route", "bucket", "sql_instance", "firewall", "service_account"}

// cloudScope checks that a declaration's project falls under a cloud root
// and no exclude, or, for a folder or organization, that an organization
// root exists. what words the declaration for the message.
func (v *validator) cloudScope(key, project string, above bool, what string) {
	if above {
		if !slices.ContainsFunc(v.roots, Ref.cloudOrg) {
			v.fail(key, "names a folder or organization, but no organization is a root: list it under roots.cloud, or name a project")
		}
		return
	}
	r, ok := ParseID("cloud:" + ProviderGCP + ":" + project)
	if !ok || v.rootOf(r) == nil {
		v.fail(key, "%s is in %s, which falls under no cloud root: %s never adds scope", what, project, what)
		return
	}
	if i := slices.IndexFunc(v.excludes, func(x Ref) bool { return Excludes(x, r) }); i >= 0 {
		v.fail(key, "%s is in %s, which is excluded by %s: exclude always wins", what, project, v.excludes[i].ID)
	}
}

// cloudSubjectUnder checks that an accepted risk's cloud subject lies in
// the entry's asset, as the report pairs them: in the project when the
// asset is a project, and in a project, a folder or that organization when
// it is an organization root. Intake can tell a project is under an
// organization only by locator (Under): which organization holds a project
// is read in Recon, not here.
func cloudSubjectUnder(asset Ref, subject, project string, above bool) error {
	switch {
	case asset.Kind != KindCloud:
		return fmt.Errorf("names a Google Cloud resource, but the entry's asset %s is not a cloud root or project: name the project the resource is in, or the organization root", asset.ID)
	case !asset.cloudOrg() && above:
		return fmt.Errorf("names a folder or organization, which is not in %s: name the organization root as the asset", asset.ID)
	case !asset.cloudOrg():
		if "cloud:"+ProviderGCP+":"+project != asset.ID {
			return fmt.Errorf("is in %s, not in %s, the entry's asset: name the asset the report printed with this subject", project, asset.ID)
		}
	case above:
		rest := strings.TrimPrefix(subject, ProviderGCP+":")
		if org, ok := strings.CutPrefix(rest, "organizations/"); ok {
			if n, _, _ := strings.Cut(org, "/"); "organizations/"+n != asset.tenant {
				return fmt.Errorf("names organizations/%s, not %s, the entry's asset", n, asset.ID)
			}
		}
	default:
		r, ok := ParseID("cloud:" + ProviderGCP + ":" + project)
		if !ok || !Under(r, asset) {
			return fmt.Errorf("is in %s, which is not under %s, the entry's asset", project, asset.ID)
		}
	}
	return nil
}

// exposedResource checks intent.exposed_on_purpose[i].resource: a bucket
// only, the only GCP exposure finding being gcp.bucket_public.
func (v *validator) exposedResource(key, s string) {
	c, err := parseCloudResource(s, cloudKinds...)
	switch {
	case err != nil:
		v.fail(key, "%s", err.Error())
	case c.Kind != "buckets":
		v.fail(key, "`%s`: only a bucket can be declared public on purpose in this build; no finding about a %s is lowered by it.", s, cloudKindWord(c.Kind))
	default:
		v.cloudScope(key, c.Project, false, "the bucket")
	}
}

func cloudKindWord(kind string) string {
	switch kind {
	case "sql":
		return "Cloud SQL instance"
	case "firewalls":
		return "firewall rule"
	case "serviceAccounts":
		return "service account"
	case "members":
		return "role member"
	case "auditConfigs":
		return "audit configuration"
	case "sinks":
		return "log sink"
	case "exclusions":
		return "log exclusion"
	}
	return strings.TrimSuffix(kind, "s")
}

// quotaProject checks a cloud root's quota_project: a project under that
// root and not excluded (docs/spec/gcp-collector.md, "Credentials"). It is
// a scope decision, never a credential.
func (v *validator) quotaProject(key string, r Ref, q string) {
	if q == "" {
		return
	}
	if r.Kind != KindCloud {
		return // assetSettings refused the key on another kind.
	}
	if v.rootOf(r) == nil || !slices.ContainsFunc(v.roots, func(root Ref) bool { return root.ID == r.ID }) {
		v.fail(key, "is taken only by a cloud root's own assets entry; %s is not a root", r.ID)
		return
	}
	p, ok := ParseID("cloud:" + ProviderGCP + ":" + q)
	switch {
	case !ok || p.cloudOrg():
		v.fail(key, "%q is not a GCP project id", q)
	case p.ID != r.ID && !Under(p, r):
		v.fail(key, "%s is not under %s: scheck never charges a project outside the root it reads", q, r.ID)
	default:
		if i := slices.IndexFunc(v.excludes, func(x Ref) bool { return Excludes(x, p) }); i >= 0 {
			v.fail(key, "%s is excluded by %s: exclude always wins", q, v.excludes[i].ID)
		}
	}
}
