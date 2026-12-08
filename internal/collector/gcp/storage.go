package gcp

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/b87/scheck/internal/finding"
)

// The storage rules over a project's buckets (docs/spec/gcp-collector.md,
// "Public resources", "Declared backups"). Absence follows the
// recognized-absence table: a bucket's absent versioning is off and its
// absent retentionPolicy none (absentMeans); a present value of another
// shape is unknown. An absent acl or defaultObjectAcl is empty only on a
// bucket whose uniform bucket-level access is explicitly on.

const (
	IDBucketPublic            = "gcp.bucket_public"
	IDBackupBucketUnprotected = "gcp.backup_bucket_unprotected"

	// reasonPAP is a public binding on a bucket that inherits public access
	// prevention under an organization whose effective policy was not read
	// or not recognized.
	reasonPAP = "unavailable:public_access_prevention"
	// reasonObjectACLs is the standing gap of a bucket without uniform
	// bucket-level access: object ACLs are not read.
	reasonObjectACLs = "unavailable:object_acls"

	// papRole is the optional role that reads the effective policy
	// (docs/spec/gcp-collector.md, "Credentials"; unconfirmed).
	papRole = "Organization Policy Viewer (roles/orgpolicy.policyViewer)"
)

func init() {
	finding.Register(finding.Def{ID: IDBucketPublic, Title: "A storage bucket can be read by anyone", Category: "exposure",
		Area: finding.AreaCloud, Exposure: finding.IsExposure, Subject: "bucket", Judges: "storage buckets anyone can read",
		BaseSeverity: finding.SevHigh, Ceiling: finding.SevHigh, ReadsDeclarations: true,
		CeilingWhy:  "capped at high: what the bucket holds was not read, so scheck cannot say what anyone can take from it.",
		Impact:      "Anyone who knows or guesses the bucket name can read what it holds, without signing in. Bucket names are often guessable, and scanners try them.",
		Remediation: finding.Remediation{Summary: "If the bucket is not meant to be public, remove `allUsers` and `allAuthenticatedUsers` from its permissions and turn on public access prevention. If it is meant to be public (a website, public downloads), declare it under `intent.exposed_on_purpose` with `resource: gcp:<project>/buckets/<bucket>`, an audience and a reason, and keep nothing else in it."}})
	finding.Register(finding.Def{ID: IDBackupBucketUnprotected, Title: "The bucket you said holds backups can be emptied for good", Category: "integrity",
		Area: finding.AreaData, Exposure: finding.NotExposure, Subject: "bucket", Judges: "declared backup buckets without versioning or a retention policy",
		BaseSeverity: finding.SevMedium, Ceiling: finding.SevHigh, ReadsDeclarations: true,
		CeilingWhy: "capped at high: whether a backup restores, and what else holds a copy, was not read.",
		Attributes: []finding.AttributeRaise{{Name: "workload_can_delete", Delta: +1,
			Why: "A service account can delete objects in this bucket, so a flaw in what runs as it can destroy the backups; this ranks one step higher."}},
		Impact: "Anyone who obtains a credential allowed to delete objects in this bucket, such as the application's service account, can delete your backups for good. An attacker who wants a ransom does exactly that first.",
		Remediation: finding.Remediation{Summary: "Add a retention policy to the backup bucket (lock it once you are sure of the period), or at least turn on versioning. " +
			"Make sure the application's service account can write new backups but cannot delete them."}})
}

// Bucket is one bucket, as read. A pointer is nil when Google left the
// field out or it was of a shape scheck does not read.
type Bucket struct {
	Name string `json:"name"`
	// Uniform is iamConfiguration.uniformBucketLevelAccess.enabled.
	Uniform *bool `json:"uniform_access,omitempty"`
	// PAP is iamConfiguration.publicAccessPrevention as written ("" when
	// absent).
	PAP        string `json:"public_access_prevention,omitempty"`
	Versioning *bool  `json:"versioning,omitempty"`
	// Retention says retentionPolicy was present, with its period in
	// seconds as written and whether it is locked.
	Retention       bool   `json:"retention_policy"`
	RetentionPeriod string `json:"retention_period,omitempty"`
	RetentionLocked *bool  `json:"retention_locked,omitempty"`
	// SoftDelete is softDeletePolicy.retentionDurationSeconds as written.
	SoftDelete string `json:"soft_delete_seconds,omitempty"`
	// ACL and DefaultACL are the entities of the bucket ACL and the
	// default object ACL; ACLKnown says both lists are known: returned, or
	// absent on a bucket with uniform access on.
	ACL        []string `json:"acl,omitempty"`
	DefaultACL []string `json:"default_object_acl,omitempty"`
	ACLKnown   bool     `json:"acl_known"`
	// Unrecognized says a read field was of a shape scheck does not read,
	// or redacted.
	Unrecognized bool `json:"unrecognized,omitempty"`
}

// BucketPolicy is one bucket's IAM policy, read by its own GET.
type BucketPolicy struct {
	Bucket string     `json:"bucket"`
	Policy PolicyRead `json:"policy"`
}

// EffectivePolicy is the project's effective public access prevention:
// Enforced is nil when the read failed or its rules were not recognized.
type EffectivePolicy struct {
	Read     Read  `json:"read"`
	Enforced *bool `json:"enforced,omitempty"`
}

func decodeBucket(it map[string]any) (Bucket, bool) {
	n, ok := name(it)
	if !ok {
		return Bucket{}, false
	}
	b := Bucket{Name: n}
	marked := func(s string) bool { return strings.Contains(s, "[REDACTED:") }
	cfg, present := object(it, "iamConfiguration")
	b.Unrecognized = present && cfg == nil
	if cfg != nil {
		ubla, present := object(cfg, "uniformBucketLevelAccess")
		b.Unrecognized = b.Unrecognized || present && ubla == nil
		b.Uniform = boolean(ubla, "enabled")
		b.PAP, _ = cfg["publicAccessPrevention"].(string)
		b.Unrecognized = b.Unrecognized || marked(b.PAP)
	}
	if v, present := object(it, "versioning"); v != nil {
		b.Versioning = boolean(v, "enabled")
	} else if present {
		b.Unrecognized = true
	} else if absentMeans["bucket.versioning"] {
		f := false
		b.Versioning = &f
	}
	if r, present := object(it, "retentionPolicy"); r != nil {
		b.Retention = true
		b.RetentionPeriod = scalarText(r["retentionPeriod"])
		b.RetentionLocked = boolean(r, "isLocked")
	} else if present {
		b.Unrecognized = true
	}
	if sd, _ := object(it, "softDeletePolicy"); sd != nil {
		b.SoftDelete = scalarText(sd["retentionDurationSeconds"])
	}
	known := true
	for _, f := range []struct {
		key  string
		into *[]string
	}{{"acl", &b.ACL}, {"defaultObjectAcl", &b.DefaultACL}} {
		v, present := it[f.key]
		if !present {
			// Absent is empty only where uniform access makes it so
			// (docs/spec/gcp-collector.md, "Public resources").
			known = known && b.Uniform != nil && *b.Uniform
			continue
		}
		arr, ok := v.([]any)
		if !ok {
			known = false
			continue
		}
		for _, raw := range arr {
			obj, _ := raw.(map[string]any)
			e, ok := obj["entity"].(string)
			if !ok || e == "" || marked(e) {
				known = false
				continue
			}
			*f.into = append(*f.into, e)
		}
	}
	b.ACLKnown = known
	return b, true
}

// scalarText is a number or string field as written; "" otherwise.
func scalarText(v any) string {
	switch x := v.(type) {
	case string:
		if strings.Contains(x, "[REDACTED:") {
			return ""
		}
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case json.Number:
		return x.String()
	}
	return ""
}

// readEffective types the effective policy read: enforced only when every
// rule says enforce true, not enforced only when every rule says false;
// no rules, a mixed answer, a rule with a condition or another shape is
// not recognized (docs/spec/gcp-collector.md, "Effective policy": what no
// rules means is unconfirmed; a condition's text is not kept, so a
// conditional rule cannot be read as applying to the project or not).
func readEffective(read Read, body []byte) EffectivePolicy {
	ep := EffectivePolicy{Read: read}
	if !read.Usable() {
		return ep
	}
	var doc map[string]any
	if json.Unmarshal(body, &doc) != nil {
		return ep
	}
	spec, _ := object(doc, "spec")
	rules, ok := array(spec, "rules")
	if !ok || len(rules) == 0 {
		return ep
	}
	t, f := 0, 0
	for _, raw := range rules {
		r, _ := raw.(map[string]any)
		if _, conditional := r["condition"]; conditional {
			return ep
		}
		switch e := boolean(r, "enforce"); {
		case e == nil:
			return ep
		case *e:
			t++
		default:
			f++
		}
	}
	switch {
	case f == 0:
		v := true
		ep.Enforced = &v
	case t == 0:
		v := false
		ep.Enforced = &v
	}
	return ep
}

// bucketSubject is a bucket as a judgment's subject.
func bucketSubject(project, bucket string) finding.Subject {
	return finding.Subject{Kind: "bucket", Key: "gcp:" + project + "/buckets/" + bucket, Label: bucket + " in " + project}
}

// policyOf is a bucket's policy read; nil when Check did not read it.
func (p ProjectRead) policyOf(bucket string) *PolicyRead {
	for i := range p.BucketPolicies {
		if p.BucketPolicies[i].Bucket == bucket {
			return &p.BucketPolicies[i].Policy
		}
	}
	return nil
}

// parentKind is the kind of a project's parent: organization, folder, none,
// or "" when not known.
func (e Evidence) parentKind(p ProjectRead) string {
	if e.Binding.Organization != "" {
		return "organization"
	}
	return p.Parent
}

// bucketJudgments are gcp.bucket_public over every project read: one per
// bucket, and one abstention on a list not read whole.
func bucketJudgments(e Evidence, asset string, c Context, lv levels) []finding.Judgment {
	var out []finding.Judgment
	if e.Check == nil {
		return out
	}
	for _, p := range e.Check.Projects {
		owner := c.owner(p.ID, asset)
		if !p.Buckets.Complete {
			text := "The bucket list of " + p.ID + " was not read whole."
			if !p.Buckets.Read() {
				text = "The buckets of " + p.ID + " were not read."
			}
			out = append(out, finding.Judgment{ID: IDBucketPublic, Asset: owner, Subject: subjectList(p.ID, "buckets", "bucket", "buckets of "+p.ID),
				Verdict: abstained, Reason: p.Buckets.Reason(e.Check.Cut), Reads: requestIDs(p.Buckets.Reads), NotChecked: []string{text}})
		}
		above := e.inheritedPublic(p, lv)
		for _, b := range p.Buckets.Items {
			out = append(out, bucketPublic(e, p, b, owner, above))
		}
	}
	return out
}

// inherited is what the policies above a project's buckets say about
// public access to their objects: the project's own policy, and under an
// organization root its folders and the organization
// (docs/spec/gcp-collector.md, "Public resources"). held are public grants
// of a role that reaches objects in every bucket below; open are public
// grants scheck cannot rule in or out, with the reason of the first; gap is
// the first level not read whole, nil when every level above was; levels
// are the levels read, for the excerpt. reads are every level's read, which
// a judgment that nothing is public rests on; heldReads only those of the
// levels holding a grant in held.
type inherited struct {
	held, open []string
	openReason string
	gap        *gap
	reads      []string
	heldReads  []string
	levels     []string
}

func (e Evidence) inheritedPublic(p ProjectRead, lv levels) inherited {
	var in inherited
	chain, complete := e.chain(p, lv)
	for _, pol := range chain {
		in.reads = append(in.reads, requestIDs([]Read{pol.Read})...)
		switch {
		case !pol.Read.answered():
			if in.gap == nil {
				in.gap = &gap{readReason(pol.Read), "The policy of " + pol.Level + ", which every bucket in " + p.ID + " inherits, was not read."}
			}
			continue
		case !pol.Whole:
			if in.gap == nil {
				in.gap = &gap{reasonEvidence, "Part of the policy of " + pol.Level + ", which every bucket in " + p.ID + " inherits, was not recognized or was redacted."}
			}
		}
		in.levels = append(in.levels, pol.Level)
		at := pol.Read.CollectedAt
		for _, bd := range pol.Bindings {
			act, _ := active(bd, at)
			if act == expired {
				continue
			}
			if in.gap == nil && slices.ContainsFunc(bd.Members, unrecognized) {
				in.gap = &gap{reasonEvidence, "A member of a kind scheck does not recognise holds a role on " + pol.Level + ", which every bucket in " + p.ID + " inherits."}
			}
			if slices.Contains(nonObjectRoles, bd.Role) {
				continue
			}
			for _, s := range bd.Members {
				m := readMember(s)
				if m.kind != memberPublic {
					continue
				}
				_, reaches := bucketRoleWords[bd.Role]
				text := publicWords(m.written) + " holds " + bucketRoleText(bd.Role) + " on " + pol.Level + ", which every bucket in " + p.ID + " inherits"
				switch {
				case act != activeNow:
					in.open = append(in.open, text+" (with a condition scheck does not interpret)")
					in.openReason = cmpOr(in.openReason, reasonCondition)
				case reaches:
					in.held = append(in.held, text)
					if !slices.Contains(in.heldReads, pol.Read.RequestID) {
						in.heldReads = append(in.heldReads, requestIDs([]Read{pol.Read})...)
					}
				default:
					in.open = append(in.open, publicWords(m.written)+" holds "+bd.Role+" on "+pol.Level+", and whether that role reaches objects in buckets was not recognized")
					in.openReason = cmpOr(in.openReason, reasonEvidence)
				}
			}
		}
	}
	if in.gap == nil && !complete {
		switch {
		case e.Binding.Organization == "":
			in.gap = &gap{reasonInherited, "The policies of the folder or organization above " + p.ID + ", which its buckets inherit, were not read."}
		case e.Check.Cut != "":
			in.gap = &gap{cutReason(e.Check.Cut), "Not every policy from the organization down to " + p.ID + " was read."}
		default:
			in.gap = &gap{reasonInventory, "Not every policy from the organization down to " + p.ID + " was read."}
		}
	}
	return in
}

func bucketPublic(e Evidence, p ProjectRead, b Bucket, owner string, above inherited) finding.Judgment {
	reads := requestIDs(p.Buckets.Reads)
	pol := p.policyOf(b.Name)
	if pol != nil {
		reads = append(reads, requestIDs([]Read{pol.Read})...)
	}
	j := finding.Judgment{ID: IDBucketPublic, Asset: owner, Subject: bucketSubject(p.ID, b.Name), Verdict: abstained, Reason: reasonEvidence, Reads: reads}
	var held, open []string
	if pol != nil {
		at := pol.Read.CollectedAt
		for _, bd := range pol.Bindings {
			act, until := active(bd, at)
			if act == expired {
				continue
			}
			for _, s := range bd.Members {
				m := readMember(s)
				if m.kind != memberPublic {
					continue
				}
				text := publicWords(m.written) + " holds " + bucketRoleText(bd.Role)
				switch act {
				case activeNow:
					if !until.IsZero() {
						text += " until " + until.UTC().Format(time.RFC3339) + ", after the policy read"
					}
					held = append(held, text)
				default:
					open = append(open, text+" (with a condition scheck does not interpret)")
				}
			}
		}
	}
	for _, list := range []struct {
		name     string
		entities []string
	}{{"the bucket ACL", b.ACL}, {"the default object ACL", b.DefaultACL}} {
		for _, ent := range list.entities {
			if ent == "allUsers" || ent == "allAuthenticatedUsers" {
				held = append(held, publicWords(ent)+" is an entity of "+list.name)
			}
		}
	}
	// A public grant on a level above reaches the bucket's objects as
	// surely as one on the bucket (docs/spec/gcp-collector.md, "Public
	// resources").
	held = append(held, above.held...)
	if len(held) > 0 {
		j.Reads = append(j.Reads, above.heldReads...)
	} else {
		j.Reads = append(j.Reads, above.reads...)
	}
	if b.Uniform == nil || !*b.Uniform {
		j.NotChecked = append(j.NotChecked, "Uniform bucket-level access is not on for "+b.Name+", so single objects may be public through object ACLs, which were not read.")
	}
	inheritedPAP := b.PAP == "inherited" || b.PAP == "unspecified"
	orgEnforced := inheritedPAP && p.PAP != nil && p.PAP.Enforced != nil && *p.PAP.Enforced &&
		(e.parentKind(p) == "organization" || e.parentKind(p) == "folder")
	if len(held) == 0 {
		// What stops "nothing public" from being observed, first found.
		var stop *gap
		switch {
		case pol == nil:
			stop = &gap{cutReason(e.Check.Cut), "The IAM policy of " + b.Name + " was not read."}
		case !pol.Read.answered():
			stop = &gap{readReason(pol.Read), "The IAM policy of " + b.Name + " was not read."}
		case len(open) > 0:
			stop = &gap{reasonCondition, ""}
			j.Excerpt = "On " + b.Name + ": " + strings.Join(open, "; ") + "."
		case !pol.Whole || b.Unrecognized:
			stop = &gap{reasonEvidence, "Part of the IAM policy or settings of " + b.Name + " was not recognized or was redacted."}
		case !b.ACLKnown:
			stop = &gap{reasonEvidence, "The ACL and default object ACL of " + b.Name + " were not returned, so public access granted through them was not ruled out."}
		case above.gap != nil:
			stop = above.gap
		case len(above.open) > 0:
			stop = &gap{above.openReason, ""}
			j.Excerpt = "Above " + b.Name + ": " + strings.Join(above.open, "; ") + "."
		}
		switch {
		case stop == nil:
			j.Verdict, j.Reason = disproved, ""
			j.Excerpt = "No binding in the IAM policy of " + b.Name + " or in the policies of " + strings.Join(above.levels, ", ") +
				" above it, and no entry of its ACL or default object ACL, gives allUsers or allAuthenticatedUsers access to its objects."
		case b.PAP == "enforced":
			// Prevention blocks every public grant, whatever was not read.
			j.Verdict, j.Reason = disproved, ""
			j.Excerpt = "Public access prevention is enforced on " + b.Name + ", so no grant or ACL entry can give allUsers or allAuthenticatedUsers access to it."
		case orgEnforced:
			j.Verdict, j.Reason = disproved, ""
			j.Reads = append(j.Reads, requestIDs([]Read{p.PAP.Read})...)
			j.Excerpt = "The organization policy enforces public access prevention on " + p.ID + ", so no grant or ACL entry can give allUsers or allAuthenticatedUsers access to " + b.Name + "."
		default:
			j.Reason = stop.reason
			if stop.text != "" {
				j.NotChecked = append(j.NotChecked, stop.text)
			}
		}
		return j
	}
	excerpt := "On " + b.Name + ": " + strings.Join(held, "; ") + "."
	j.Excerpt = excerpt
	switch parent := e.parentKind(p); {
	case b.PAP == "enforced":
		j.Verdict, j.Reason = disproved, ""
		j.Excerpt = excerpt + " Public access prevention is enforced on the bucket, so the public binding has no effect; remove it."
	case !inheritedPAP:
		j.NotChecked = append(j.NotChecked, "The public access prevention setting of "+b.Name+" was not returned or not recognized.")
	case parent == "none":
		j.Verdict, j.Reason = fired, ""
		j.Excerpt = excerpt + " Public access prevention is inherited, and " + p.ID + " belongs to no organization, so nothing enforces it."
	case parent != "organization" && parent != "folder":
		j.NotChecked = append(j.NotChecked, "Whether "+p.ID+" belongs to an organization was not read.")
	case p.PAP == nil || p.PAP.Enforced == nil:
		j.Reason = reasonPAP
		why := "was not read"
		if p.PAP != nil && p.PAP.Read.answered() {
			why = "was not recognized"
		} else if p.PAP != nil && p.PAP.Read.Reason != "" {
			why = "was not read (" + readReason(p.PAP.Read) + ")"
		}
		j.NotChecked = append(j.NotChecked, "The bucket inherits public access prevention from the organization, and the effective organization policy for "+p.ID+" "+why+
			". Grant the credential "+papRole+" on the cloud root so scheck can read it.")
	case *p.PAP.Enforced:
		j.Verdict, j.Reason = disproved, ""
		j.Reads = append(j.Reads, requestIDs([]Read{p.PAP.Read})...)
		j.Excerpt = excerpt + " The organization policy enforces public access prevention on " + p.ID + ", so the public binding has no effect; remove it."
	default:
		j.Verdict, j.Reason = fired, ""
		j.Reads = append(j.Reads, requestIDs([]Read{p.PAP.Read})...)
		j.Excerpt = excerpt + " Public access prevention is inherited, and the effective organization policy for " + p.ID + " does not enforce it."
	}
	if j.Verdict == fired {
		j.NotChecked = append(j.NotChecked, "What the bucket holds was not read.")
	}
	return j
}

// BackupResource is one data.backups[].resource: the project, the kind
// (buckets or sql) and the name, and the entry's index.
type BackupResource struct {
	Index   int
	Project string
	Kind    string
	Name    string
}

// owns says the root holds a project: a project root its own; an
// organization root any project its walk returned. known is false when the
// walk was not whole, so a project it did not return may still be its.
func (e Evidence) owns(project string) (owned, known bool) {
	if e.Binding.Organization == "" {
		return project == e.Binding.Project, true
	}
	listed, whole := e.Listed(project)
	return listed, listed || whole
}

// backupJudgments are gcp.backup_bucket_unprotected on each declared
// backup bucket under the root. A bucket nobody declared never fires
// (docs/spec/gcp-collector.md, "Declared backups").
func backupJudgments(e Evidence, asset string, c Context) []finding.Judgment {
	var out []finding.Judgment
	for _, br := range c.BackupResources {
		if br.Kind != "buckets" {
			continue
		}
		owned, known := e.owns(br.Project)
		if known && !owned {
			continue
		}
		owner := c.owner(br.Project, asset)
		j := finding.Judgment{ID: IDBackupBucketUnprotected, Asset: owner, Subject: bucketSubject(br.Project, br.Name), Verdict: abstained, Reason: reasonEvidence, Reads: []string{}}
		source := fmt.Sprintf("data.backups[%d]", br.Index)
		if !known {
			j.Reason = reasonInventory
			j.NotChecked = []string{"The organization's hierarchy was not read whole, so whether " + br.Project + " (" + source + ") is under this root was not settled."}
			out = append(out, j)
			continue
		}
		var p *ProjectRead
		if e.Check != nil {
			for i := range e.Check.Projects {
				if e.Check.Projects[i].ID == br.Project {
					p = &e.Check.Projects[i]
				}
			}
		}
		if p == nil {
			j.Reason = reasonInventory
			if e.Check != nil && e.Check.Cut != "" {
				j.Reason = cutReason(e.Check.Cut)
			}
			j.NotChecked = []string{"The project " + br.Project + " that " + source + " names was not read."}
			out = append(out, j)
			continue
		}
		j.Reads = requestIDs(p.Buckets.Reads)
		i := slices.IndexFunc(p.Buckets.Items, func(b Bucket) bool { return b.Name == br.Name })
		switch {
		case !p.Buckets.Read():
			j.Reason = p.Buckets.Reason(e.Check.Cut)
			j.NotChecked = []string{"The buckets of " + br.Project + " were not read."}
		case i < 0 && p.Buckets.Complete:
			j.NotChecked = []string{source + " names " + br.Name + ", and the complete bucket list of " + br.Project + " has no such bucket."}
		case i < 0:
			j.Reason = p.Buckets.Reason(e.Check.Cut)
			j.NotChecked = []string{source + " names " + br.Name + ", which is not in the part of the bucket list of " + br.Project + " that was read."}
		default:
			j = backupBucket(j, p.Buckets.Items[i], p, source)
		}
		out = append(out, j)
	}
	return out
}

func backupBucket(j finding.Judgment, b Bucket, p *ProjectRead, source string) finding.Judgment {
	switch {
	case b.Retention && b.RetentionPeriod != "":
		lock := "it is not locked, so whoever can change the bucket can still remove it"
		switch {
		case b.RetentionLocked == nil:
			lock = "whether it is locked was not returned"
		case *b.RetentionLocked:
			lock = "it is locked"
		}
		j.Verdict, j.Reason = disproved, ""
		j.Excerpt = b.Name + " (" + source + ") has a retention policy of " + duration(b.RetentionPeriod) + "; " + lock + "."
		return j
	case b.Versioning != nil && *b.Versioning:
		j.Verdict, j.Reason = disproved, ""
		j.Excerpt = b.Name + " (" + source + ") keeps old versions of its objects (versioning is on). Anyone who can delete objects can still delete old versions; a locked retention policy is what holds."
		return j
	case b.Retention || b.Unrecognized:
		j.NotChecked = []string{"The retention or versioning settings of " + b.Name + " were not recognized or were redacted."}
		return j
	case b.Versioning == nil:
		j.NotChecked = []string{"Whether versioning is on for " + b.Name + " was not recognized."}
		return j
	case !absentMeans["bucket.retention_policy"]:
		// b.Retention is false only when retentionPolicy was absent.
		j.NotChecked = []string{b.Name + " has versioning off and returned no retention policy; an absent retention policy is not read as none."}
		return j
	}
	j.Verdict, j.Reason = fired, ""
	soft := "the soft-delete period was not returned"
	switch s := b.SoftDelete; {
	case s == "0":
		soft = "soft delete is off, so deleted objects cannot be recovered"
	case s != "":
		soft = "deleted objects can be recovered for " + duration(s) + ", if someone notices"
	}
	j.Excerpt = b.Name + " (" + source + ") has versioning off and no retention policy; " + soft + "."
	j.NotChecked = []string{"Whether a backup restores, and what the bucket holds, were not read."}
	// The raise: a service account that can delete objects, on the
	// bucket's policy or the project's (docs/spec/gcp-collector.md,
	// "Declared backups").
	pols := []PolicyRead{p.Policy}
	if pol := p.policyOf(b.Name); pol != nil {
		pols = append([]PolicyRead{*pol}, pols...)
	}
	settledAll := true
	for _, pol := range pols {
		settledAll = settledAll && pol.Whole
		for _, bd := range pol.Bindings {
			if !objectDelete(bd.Role) {
				continue
			}
			if act, _ := active(bd, pol.Read.CollectedAt); act != activeNow {
				continue
			}
			for _, s := range bd.Members {
				m := readMember(s)
				if m.kind != memberServiceAccount || serviceAgent(m.address) {
					continue
				}
				if len(j.Attributes) == 0 {
					j.Reads = append(j.Reads, requestIDs([]Read{pol.Read})...)
					j.Attributes = []finding.Attribute{{Name: "workload_can_delete", Ref: finding.Ref{Observation: pol.Read.RequestID,
						Excerpt: "The service account " + m.address + " holds " + bd.Role + " on " + pol.Level + ", which can delete objects"}}}
				}
			}
		}
	}
	if len(j.Attributes) == 0 && !settledAll {
		j.NotChecked = append(j.NotChecked, "The bucket's or the project's policy was not read whole, so whether a service account can delete objects was not settled, and the raise for it was not applied.")
	}
	return j
}

// duration words seconds as written in days when whole, else seconds.
func duration(seconds string) string {
	n, err := strconv.ParseInt(seconds, 10, 64)
	if err != nil {
		return seconds + " seconds"
	}
	if n%86400 == 0 {
		return plural(int(n/86400), "day")
	}
	return plural(int(n), "second")
}

// undeclaredUnprotected is the readout's count of buckets not declared as
// holding backups that have neither versioning nor a retention policy, as
// recognized; atLeast when a bucket list was not read whole.
func undeclaredUnprotected(e Evidence, c Context) (n int, atLeast bool) {
	if e.Check == nil {
		return 0, false
	}
	for _, p := range e.Check.Projects {
		if p.Buckets.Read() && !p.Buckets.Complete {
			atLeast = true
		}
		for _, b := range p.Buckets.Items {
			if slices.ContainsFunc(c.BackupResources, func(br BackupResource) bool { return br.Kind == "buckets" && br.Project == p.ID && br.Name == b.Name }) {
				continue
			}
			if !b.Retention && absentMeans["bucket.retention_policy"] && b.Versioning != nil && !*b.Versioning && !b.Unrecognized {
				n++
			}
		}
	}
	return n, atLeast
}

// DeclaredBucket says what the root's reads show of a bucket that
// data.backups[].resource names (docs/spec/gcp-collector.md, "Reporting
// and coverage"): owned is false when the project is not the root's, known
// whether that is settled; listed whether its project's bucket list held
// it, whole whether that list was read whole.
func (e Evidence) DeclaredBucket(project, bucket string) (owned, known, listed, whole bool) {
	owned, known = e.owns(project)
	if !owned || e.Check == nil {
		return owned, known, false, false
	}
	for _, p := range e.Check.Projects {
		if p.ID == project {
			listed = slices.ContainsFunc(p.Buckets.Items, func(b Bucket) bool { return b.Name == bucket })
			return owned, known, listed, p.Buckets.Complete
		}
	}
	return owned, known, false, false
}

// BackupPlace is what Check saw of one declared backup bucket, for the
// context note C4 (docs/spec/engagement.md, "Context notes"): Missing when
// the project's bucket list was read whole without it; BesideDatabase when
// the project's Cloud SQL list named an instance. Each rests on a list
// seen; a list not read says nothing.
type BackupPlace struct {
	Index          int
	Project, Name  string
	Missing        bool
	BesideDatabase bool
}

// BackupPlaces are the declared backup buckets in projects Check read
// under this root.
func BackupPlaces(e Evidence, c Context) []BackupPlace {
	var out []BackupPlace
	if e.Check == nil {
		return nil
	}
	for _, br := range c.BackupResources {
		if br.Kind != "buckets" {
			continue
		}
		i := slices.IndexFunc(e.Check.Projects, func(p ProjectRead) bool { return p.ID == br.Project })
		if i < 0 {
			continue
		}
		p := e.Check.Projects[i]
		place := BackupPlace{Index: br.Index, Project: br.Project, Name: br.Name}
		listed := slices.ContainsFunc(p.Buckets.Items, func(b Bucket) bool { return b.Name == br.Name })
		place.Missing = p.Buckets.Read() && p.Buckets.Complete && !listed
		place.BesideDatabase = p.SQL.Read() && len(p.SQL.Items) > 0
		if place.Missing || place.BesideDatabase {
			out = append(out, place)
		}
	}
	return out
}
