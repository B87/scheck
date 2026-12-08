package engagement

import (
	"fmt"
	"slices"
	"strings"
)

// The interview's four Google Cloud questions (G1 step 5,
// docs/spec/engagement.md, "Intake"): who should hold Owner or Editor in
// each cloud root, the personal Google accounts used there, where database
// backups are kept, and which buckets are public on purpose. Each is asked
// only when the file names a cloud root, and none contacts anything.

const (
	promptGCPGoogle = "Does anyone use a personal Google account (such as an @gmail.com address) or another non-company Google account in Google Cloud? Whose is it? One block per person. If nobody does, or you do not know, leave this blank.\n" +
		"In the Google Cloud console, IAM lists every member; look for addresses outside your company's domain, including ones added for agencies or freelancers.\n" +
		"  handle: dani\n" +
		"  google: dani.dev@gmail.com\n" +
		"Use a handle you named earlier. For someone you have not named, add kind: employee, contractor, shared, service, or break_glass. Do not guess an address: an account nobody names is reported as one nobody could say whose it is."
	promptGCPAdmins = "For each Google Cloud project or organization you listed, who should hold Owner or Editor? In the Google Cloud console, open IAM and filter by Owner and Editor. Name only people: service accounts are judged separately. One block each, with a blank line between, using handles from your list. If you cannot name them for one, leave it out: scheck then reports who holds those roles and does not say whether they should.\n" +
		"  where: gcp:organizations/123456789012\n" +
		"  handles: dani\n" +
		"\n" +
		"  where: gcp:example-prod\n" +
		"  handles: dani, sam\n" +
		"A person you name here needs a workspace or google address from the earlier answers, so scheck can find them. A project you listed by itself is judged only against its own list. Projects in an organization you listed use the organization's list, unless they have their own."
	promptGCPBackups = "Where are your database backups kept? One block each. Give the Google Cloud project and the bucket, or say they are kept outside Google Cloud, or that you do not know. Cloud SQL's automatic backups are not a bucket, and scheck checks them itself: name only buckets, or places outside Google Cloud.\n" +
		"  project: example-prod\n" +
		"  bucket: example-db-backups\n" +
		"or\n" +
		"  outside: a few words on where, such as a disk in the office\n" +
		"or\n" +
		"  unknown\n" +
		"scheck checks that a bucket you name keeps old versions or a retention rule. It reads settings, never the backups."
	promptGCPPublic = "Which storage buckets are public on purpose, such as a website or public downloads? One block each. Naming one only lowers the finding that says that bucket is public. It changes nothing else. If none is, or you are not sure, leave this blank.\n" +
		"  project: example-prod\n" +
		"  bucket: example-downloads\n" +
		"  reason: public downloads for customers"
)

func gcpQuestions() (google, admins, backups, public Question) {
	google = Question{ID: "gcp_google", Prompt: promptGCPGoogle,
		Consumers: []Consumer{{ID: "identity.unattributed_admin", Slice: "G1"}, {ID: "identity.external_admin", Slice: "G1"}, {ID: "gcp.people_attribution", Slice: "G1"}},
		answered:  func(f *File) bool { return !hasCloud(f) || anyGoogle(f) },
		apply:     applyGCPGoogle}
	admins = Question{ID: "gcp_admins", Prompt: promptGCPAdmins,
		Consumers: []Consumer{{ID: "identity.unexpected_admin", Slice: "G1"}, {ID: "gcp.admins_by_root", Slice: "G1"}},
		answered:  func(f *File) bool { return len(cloudAdminOffers(f)) == 0 },
		apply:     applyGCPAdmins,
		offer:     offerCloudRoots}
	backups = Question{ID: "gcp_backups", Prompt: promptGCPBackups,
		Consumers: []Consumer{{ID: "gcp.backup_bucket_unprotected", Slice: "G1"}, {ID: "context.backups", Slice: "G1"}},
		answered:  func(f *File) bool { return !hasCloud(f) || len(f.Data.Backups) > 0 },
		apply:     applyGCPBackups,
		notes:     backupsNotes}
	public = Question{ID: "gcp_public", Prompt: promptGCPPublic,
		Consumers: []Consumer{{ID: "gcp.bucket_public", Slice: "G1"}, {ID: "severity.exposed_resource", Slice: "G1"}},
		answered: func(f *File) bool {
			return !hasCloud(f) || slices.ContainsFunc(f.Intent.ExposedOnPurpose, func(e Exposure) bool { return e.Resource != "" })
		},
		apply: applyGCPPublic}
	return
}

func hasCloud(f *File) bool {
	return slices.ContainsFunc(f.Roots, func(r Locator) bool { return r.Cloud != "" })
}

func anyGoogle(f *File) bool {
	for _, p := range f.People {
		if len(p.Google) > 0 {
			return true
		}
	}
	return false
}

// adminsCloud is the cloud locator an access.admins key names: the key as
// a cloud root is written, or an assets name for a cloud asset; "" for a
// SaaS tenant or anything else.
func adminsCloud(f *File, key string) string {
	if strings.HasPrefix(key, ProviderGCP+":") {
		return key
	}
	if a, ok := f.Assets[key]; ok && a.Cloud != "" {
		return a.Cloud
	}
	return ""
}

// adminsKeyFor is the access.admins key already naming the cloud root
// written as root, else "".
func adminsKeyFor(f *File, root string) string {
	for key := range f.Access.Admins {
		if adminsCloud(f, key) == root {
			return key
		}
	}
	return ""
}

// cloudAdminOffers are the cloud roots, as written, access.admins has no
// entry for, by the root's value or its assets name.
func cloudAdminOffers(f *File) []string {
	var out []string
	for _, r := range f.Roots {
		if r.Cloud != "" && adminsKeyFor(f, r.Cloud) == "" {
			out = append(out, r.Cloud)
		}
	}
	return out
}

func offerCloudRoots(f *File) string {
	roots := cloudAdminOffers(f)
	if len(roots) == 0 {
		return ""
	}
	return "Your Google Cloud roots: " + strings.Join(roots, ", ")
}

// applyGCPGoogle adds people[].google: to a named handle, or to a new one
// with its kind.
func applyGCPGoogle(f *File, answer string) error {
	blocks, err := blocksOf(answer)
	if err != nil {
		return err
	}
	if f.People == nil {
		f.People = map[string]Person{}
	}
	for _, block := range blocks {
		h, g := block["handle"], strings.ToLower(block["google"])
		if !nameRe.MatchString(h) {
			return fmt.Errorf("handle %q must be lowercase letters, digits and hyphens", h)
		}
		if !isAddress(g) {
			return fmt.Errorf("google %q is not an email address; leave this person out if you do not know it", block["google"])
		}
		for other, p := range f.People {
			if slices.ContainsFunc(slices.Concat(p.Workspace, p.Google), func(a string) bool { return strings.EqualFold(a, g) }) {
				return fmt.Errorf("%s is already %s's address; one address belongs to one handle", g, other)
			}
		}
		p, named := f.People[h]
		if !named {
			if block["kind"] == "" {
				return fmt.Errorf("%s is not a handle you named; add kind: employee, contractor, shared, service, or break_glass", h)
			}
			kind, err := normKind(block["kind"])
			if err != nil {
				return err
			}
			if kind == "shared" {
				return fmt.Errorf("%s is a shared login: name it in the people answer, with used_by", h)
			}
			p = Person{Kind: kind}
		}
		p.Google = append(p.Google, g)
		f.People[h] = p
	}
	return nil
}

// applyGCPAdmins adds access.admins keyed by a cloud root as written.
func applyGCPAdmins(f *File, answer string) error {
	blocks, err := blocksOf(answer)
	if err != nil {
		return err
	}
	if f.Access.Admins == nil {
		f.Access.Admins = map[string][]string{}
	}
	for _, block := range blocks {
		where := block["where"]
		if !slices.ContainsFunc(f.Roots, func(r Locator) bool { return r.Cloud != "" && r.Cloud == where }) {
			roots := make([]string, 0)
			for _, r := range f.Roots {
				if r.Cloud != "" {
					roots = append(roots, r.Cloud)
				}
			}
			return fmt.Errorf("where %q is not a Google Cloud root you listed; use one of: %s", where, strings.Join(roots, ", "))
		}
		var handles []string
		for _, h := range splitList(block["handles"]) {
			p, ok := f.People[h]
			switch {
			case !ok:
				return fmt.Errorf("%q is not a handle you have named", h)
			case len(p.Workspace) == 0 && len(p.Google) == 0:
				return fmt.Errorf("%s has no workspace or google address, so scheck could not find them in Google Cloud; add one, or leave %s out", h, h)
			}
			handles = append(handles, h)
		}
		if len(handles) == 0 {
			return fmt.Errorf("name the handles you expect, or leave %s out", where)
		}
		// One entry per root: an entry under its assets name is replaced
		// in place, never doubled (intake refuses two).
		key := where
		if existing := adminsKeyFor(f, where); existing != "" {
			key = existing
		}
		f.Access.Admins[key] = handles
	}
	return nil
}

// applyGCPBackups adds data.backups: a bucket in a project, as a resource
// locator, or where outside Google Cloud in the operator's words.
// "unknown" records nothing, as a blank answer does: the report's backups
// coverage says what it could not check (docs/spec/gcp-collector.md, "As
// built in step 5", decided 2026-12-08).
func applyGCPBackups(f *File, answer string) error {
	if unknownAnswer(answer) || strings.EqualFold(strings.TrimSpace(answer), "unknown") {
		return nil
	}
	blocks, err := blocksOf(answer)
	if err != nil {
		return err
	}
	for _, block := range blocks {
		project, bucket, outside := strings.ToLower(block["project"]), strings.ToLower(block["bucket"]), block["outside"]
		switch {
		case outside != "" && (project != "" || bucket != ""):
			return fmt.Errorf("give either project and bucket, or outside, in one block")
		case outside != "":
			f.Data.Backups = append(f.Data.Backups, Backup{Where: outside})
		case project == "" || bucket == "":
			return fmt.Errorf("a backup bucket needs both project and bucket; if you do not know them, write outside: and a few words, or unknown")
		default:
			c, err := parseCloudResource(ProviderGCP+":"+project+"/buckets/"+bucket, "buckets")
			if err != nil {
				return err
			}
			f.Data.Backups = append(f.Data.Backups, Backup{Where: "Google Cloud bucket " + bucket + " in " + project, Resource: c.String()})
		}
	}
	return nil
}

func backupsNotes(answer string) []string {
	if strings.EqualFold(strings.TrimSpace(answer), "unknown") || unknownAnswer(answer) {
		return []string{"Nothing was written about backups, so scheck checks no backup bucket."}
	}
	return nil
}

// applyGCPPublic adds intent.exposed_on_purpose entries naming a bucket.
func applyGCPPublic(f *File, answer string) error {
	blocks, err := blocksOf(answer)
	if err != nil {
		return err
	}
	for _, block := range blocks {
		project, bucket, reason := strings.ToLower(block["project"]), strings.ToLower(block["bucket"]), block["reason"]
		if project == "" || bucket == "" || reason == "" {
			return fmt.Errorf("a public bucket needs project, bucket and reason")
		}
		c, err := parseCloudResource(ProviderGCP+":"+project+"/buckets/"+bucket, "buckets")
		if err != nil {
			return err
		}
		f.Intent.ExposedOnPurpose = append(f.Intent.ExposedOnPurpose, Exposure{Resource: c.String(), Audience: "internet", Reason: reason})
	}
	return nil
}
