package gcp

import (
	"slices"
	"strings"
	"testing"

	"github.com/b87/scheck/internal/engagement/gate"
	"github.com/b87/scheck/internal/finding"
)

// The storage rules (docs/spec/gcp-collector.md, "Public resources",
// "Declared backups"): each fires, is disproved and abstains, a cut bucket
// list never disproves, and Cloud Storage off is that family's only.

const exports = "gcp:example-prod/buckets/exports"

// bucketJSON is one kept bucket of the list: uniform access, public access
// prevention and extra fields as given.
func bucketJSON(name, uniform, pap, extra string) string {
	cfg := `"iamConfiguration":{"uniformBucketLevelAccess":{"enabled":` + uniform + `},"publicAccessPrevention":"` + pap + `"}`
	if extra != "" {
		extra = "," + extra
	}
	return `{"name":"` + name + `",` + cfg + extra + `}`
}

func storageWorld(buckets string, policy string) *world {
	return &world{policies: map[string]string{"example-prod": `{}`, "bucket exports": policy},
		lists: map[string]string{OpBuckets + " example-prod": "[" + buckets + "]"}}
}

func TestBucketPublic(t *testing.T) {
	public := policyOf(bind("roles/storage.objectViewer", "allUsers"))
	run := func(parent string, w *world) []finding.Judgment {
		t.Helper()
		e := checked(t, projectRoot(parent), w, Context{})
		return Judge(e, "asset", Context{})
	}
	// Fires: a public binding, inherited prevention, no organization.
	j := one(t, run("none", storageWorld(bucketJSON("exports", "true", "inherited", ""), public)), IDBucketPublic, exports, fired, "")
	if !strings.Contains(j.Excerpt, "allUsers (anyone on the internet, without signing in) holds roles/storage.objectViewer (list object names and read objects)") ||
		!strings.Contains(j.Excerpt, "belongs to no organization") {
		t.Fatal(j.Excerpt)
	}
	// Fires from the ACL alone; a role not in the table is said so.
	w := storageWorld(bucketJSON("exports", "false", "inherited", `"acl":[{"entity":"allAuthenticatedUsers"}],"defaultObjectAcl":[]`), policyOf(bind("roles/storage.insightsCollectorService", "user:a@example.com")))
	j = one(t, run("none", w), IDBucketPublic, exports, fired, "")
	if !strings.Contains(j.Excerpt, "anyone with any Google account") || !slices.ContainsFunc(j.NotChecked, func(s string) bool { return strings.Contains(s, "object ACLs") }) {
		t.Fatalf("%+v", j)
	}
	j = one(t, run("none", storageWorld(bucketJSON("exports", "true", "inherited", ""), policyOf(bind("roles/storage.fancy", "allUsers")))), IDBucketPublic, exports, fired, "")
	if !strings.Contains(j.Excerpt, "what this role allows was not recognized") {
		t.Fatal(j.Excerpt)
	}
	// Disproved: enforced on the bucket says the binding has no effect.
	j = one(t, run("none", storageWorld(bucketJSON("exports", "true", "enforced", ""), public)), IDBucketPublic, exports, disproved, "")
	if !strings.Contains(j.Excerpt, "has no effect; remove it") {
		t.Fatal(j.Excerpt)
	}
	// Disproved: nothing public, ACLs empty by uniform access.
	one(t, run("none", storageWorld(bucketJSON("exports", "true", "inherited", ""), `{}`)), IDBucketPublic, exports, disproved, "")
	// Abstains: no uniform access and no ACL returned; never "nothing public".
	one(t, run("none", storageWorld(bucketJSON("exports", "false", "inherited", ""), `{}`)), IDBucketPublic, exports, abstained, reasonEvidence)
	// Abstains: a conditional public binding.
	one(t, run("none", storageWorld(bucketJSON("exports", "true", "inherited", ""), policyOf(conditional("roles/storage.objectViewer", "resource.name.startsWith(\"x\")", "allUsers")))),
		IDBucketPublic, exports, abstained, reasonCondition)
	// Under an organization: the effective policy decides; unread or not
	// recognized abstains naming the role.
	w = storageWorld(bucketJSON("exports", "true", "inherited", ""), public)
	j = one(t, run("organization", w), IDBucketPublic, exports, abstained, reasonPAP)
	if !slices.Contains(w.sent, OpOrgPolicyPAP+" example-prod") || !strings.Contains(strings.Join(j.NotChecked, " "), "roles/orgpolicy.policyViewer") {
		t.Fatalf("%v %+v", w.sent, j)
	}
	for body, want := range map[string]string{
		`{"spec":{"rules":[{"enforce":true}]}}`:                   disproved,
		`{"spec":{"rules":[{"enforce":false}]}}`:                  fired,
		`{"spec":{"rules":[{"enforce":true},{"enforce":false}]}}`: abstained,
		`{"spec":{}}`: abstained,
		`{"spec":{"rules":[{"enforce":"[REDACTED:operator:4]"}]}}`: abstained,
		// A conditional rule may not apply to this project: never read.
		`{"spec":{"rules":[{"enforce":true,"condition":{}}]}}`:                    abstained,
		`{"spec":{"rules":[{"enforce":true},{"enforce":true,"condition":null}]}}`: abstained,
	} {
		w = storageWorld(bucketJSON("exports", "true", "inherited", ""), public)
		w.lists[OpOrgPolicyPAP+" example-prod"] = body
		reason := ""
		if want == abstained {
			reason = reasonPAP
		}
		one(t, run("folder", w), IDBucketPublic, exports, want, reason)
	}
	// A refused effective-policy read: abstains, never a pass.
	w = storageWorld(bucketJSON("exports", "true", "inherited", ""), public)
	w.status = map[string]int{OpOrgPolicyPAP + " example-prod": 403}
	one(t, run("organization", w), IDBucketPublic, exports, abstained, reasonPAP)
	// An enforced bucket needs no organization read.
	w = storageWorld(bucketJSON("exports", "true", "enforced", ""), `{}`)
	run("organization", w)
	if slices.Contains(w.sent, OpOrgPolicyPAP+" example-prod") {
		t.Fatal(w.sent)
	}
	// The bucket policy refused: abstains with its reason.
	w = storageWorld(bucketJSON("exports", "true", "inherited", ""), `{}`)
	w.status = map[string]int{OpBucketIAM + " exports": 403}
	one(t, run("none", w), IDBucketPublic, exports, abstained, "insufficient_permission:resourcemanager.projects.getIamPolicy")
	// The same with prevention enforced on the bucket: nothing can make it
	// public, whatever was not read.
	w = storageWorld(bucketJSON("exports", "true", "enforced", ""), `{}`)
	w.status = map[string]int{OpBucketIAM + " exports": 403}
	j = one(t, run("none", w), IDBucketPublic, exports, disproved, "")
	if !strings.HasPrefix(j.Excerpt, "Public access prevention is enforced on exports") {
		t.Fatal(j.Excerpt)
	}
}

// A grant on a level above reaches the bucket: gcp.bucket_public reads the
// project's policy, and under an organization root the folders' and the
// organization's, before it says nothing is public.
func TestBucketPublicInherited(t *testing.T) {
	run := func(parent string, w *world) []finding.Judgment {
		t.Helper()
		return Judge(checked(t, projectRoot(parent), w, Context{}), "asset", Context{})
	}
	clean := bucketJSON("exports", "true", "inherited", "")
	// The project's policy refused: abstains with its reason, never a pass.
	w := storageWorld(clean, `{}`)
	w.status = map[string]int{OpProjectIAM + " example-prod": 403}
	j := one(t, run("none", w), IDBucketPublic, exports, abstained, "insufficient_permission:resourcemanager.projects.getIamPolicy")
	if !strings.Contains(strings.Join(j.NotChecked, " "), "The policy of gcp:example-prod, which every bucket in example-prod inherits, was not read.") {
		t.Fatalf("%+v", j)
	}
	// The project grants anyone a role that reads objects: fires, naming
	// the level.
	w = storageWorld(clean, `{}`)
	w.policies["example-prod"] = policyOf(bind("roles/storage.objectViewer", "allUsers"))
	j = one(t, run("none", w), IDBucketPublic, exports, fired, "")
	if !strings.Contains(j.Excerpt, "allUsers (anyone on the internet, without signing in) holds roles/storage.objectViewer (list object names and read objects) on gcp:example-prod, which every bucket in example-prod inherits") ||
		!strings.Contains(j.Excerpt, "belongs to no organization") {
		t.Fatal(j.Excerpt)
	}
	// The same with prevention enforced on the bucket: disproved.
	w = storageWorld(bucketJSON("exports", "true", "enforced", ""), `{}`)
	w.policies["example-prod"] = policyOf(bind("roles/storage.objectViewer", "allUsers"))
	j = one(t, run("none", w), IDBucketPublic, exports, disproved, "")
	if !strings.Contains(j.Excerpt, "has no effect; remove it") {
		t.Fatal(j.Excerpt)
	}
	// A role known to reach no object (an invoker) leaves it disproved;
	// one not recognized either way (a basic role) leaves it undecided.
	w = storageWorld(clean, `{}`)
	w.policies["example-prod"] = policyOf(bind("roles/run.invoker", "allUsers"))
	j = one(t, run("none", w), IDBucketPublic, exports, disproved, "")
	if !strings.Contains(j.Excerpt, "or in the policies of gcp:example-prod above it") {
		t.Fatal(j.Excerpt)
	}
	w = storageWorld(clean, `{}`)
	w.policies["example-prod"] = policyOf(bind("roles/viewer", "allAuthenticatedUsers"))
	j = one(t, run("none", w), IDBucketPublic, exports, abstained, reasonEvidence)
	if !strings.Contains(j.Excerpt, "whether that role reaches objects in buckets was not recognized") {
		t.Fatal(j.Excerpt)
	}
	// A conditional public grant above: undecided.
	w = storageWorld(clean, `{}`)
	w.policies["example-prod"] = policyOf(conditional("roles/storage.objectViewer", "resource.name.startsWith(\"x\")", "allUsers"))
	one(t, run("none", w), IDBucketPublic, exports, abstained, reasonCondition)
	// A member scheck does not recognise on the project: undecided.
	w = storageWorld(clean, `{}`)
	w.policies["example-prod"] = policyOf(bind("roles/storage.objectViewer", "principalSet://goog/public:all"))
	one(t, run("none", w), IDBucketPublic, exports, abstained, reasonEvidence)
	// A project root under a folder: the levels above were not read.
	one(t, run("folder", storageWorld(clean, `{}`)), IDBucketPublic, exports, abstained, reasonInherited)
	// Under an organization root: every level read whole and clean
	// disproves; a grant on the organization fires through the effective
	// policy; the folder's policy refused abstains.
	org := orgRoot("a")
	org.Projects.Items[0].Parent = "folders/7"
	orgWorld := func(orgPolicy string) *world {
		return &world{policies: map[string]string{"organization": orgPolicy, "folders/7": `{}`, "a": `{}`},
			lists: map[string]string{OpBuckets + " a": "[" + clean + "]", OpOrgPolicyPAP + " a": `{"spec":{"rules":[{"enforce":false}]}}`}}
	}
	const sub = "gcp:a/buckets/exports"
	j = one(t, Judge(checked(t, org, orgWorld(`{}`), Context{}), "root", Context{}), IDBucketPublic, sub, disproved, "")
	if !strings.Contains(j.Excerpt, "gcp:a, gcp:folders/7, gcp:organizations/42") {
		t.Fatal(j.Excerpt)
	}
	j = one(t, Judge(checked(t, org, orgWorld(policyOf(bind("roles/storage.objectViewer", "allUsers"))), Context{}), "root", Context{}), IDBucketPublic, sub, fired, "")
	if !strings.Contains(j.Excerpt, "on gcp:organizations/42, which every bucket in a inherits") || !strings.Contains(j.Excerpt, "does not enforce it") {
		t.Fatal(j.Excerpt)
	}
	w = orgWorld(`{}`)
	w.status = map[string]int{OpFolderIAM + " 7": 403}
	one(t, Judge(checked(t, org, w, Context{}), "root", Context{}), IDBucketPublic, sub, abstained, "insufficient_permission:resourcemanager.projects.getIamPolicy")
	// The organization's policy enforcing prevention settles it, whatever
	// was not read above.
	w = orgWorld(`{}`)
	w.status = map[string]int{OpFolderIAM + " 7": 403}
	w.lists[OpOrgPolicyPAP+" a"] = `{"spec":{"rules":[{"enforce":true}]}}`
	one(t, Judge(checked(t, org, w, Context{}), "root", Context{}), IDBucketPublic, sub, disproved, "")
}

// A bucket list cut by its page cap: a public bucket seen fires, the list
// abstains, and nothing disproves over it; Cloud Storage off is the
// family's.
func TestBucketListIncompleteAndDisabled(t *testing.T) {
	w := storageWorld(bucketJSON("exports", "true", "inherited", ""), policyOf(bind("roles/storage.objectViewer", "allUsers")))
	w.pops = map[string]*gate.Population{OpBuckets + " example-prod": {Incomplete: []string{"page_limit"}}}
	js := Judge(checked(t, projectRoot("none"), w, Context{}), "asset", Context{})
	one(t, js, IDBucketPublic, exports, fired, "")
	one(t, js, IDBucketPublic, "gcp:example-prod/buckets", abstained, "limit_reached")
	w = &world{policies: map[string]string{"example-prod": `{}`}, status: map[string]int{OpBuckets + " example-prod": 403},
		reasons: map[string]string{OpBuckets + " example-prod": "unavailable:api_disabled"}}
	e := checked(t, projectRoot("none"), w, Context{})
	js = Judge(e, "asset", Context{})
	one(t, js, IDBucketPublic, "gcp:example-prod/buckets", abstained, "unavailable:api_disabled")
	// The other families are read and judged.
	if !slices.Contains(w.sent, OpFirewalls+" example-prod") || !slices.Contains(w.sent, OpLoggingSinks+" example-prod") {
		t.Fatal(w.sent)
	}
	one(t, js, IDPublicBinding, "gcp:example-prod", disproved, "")
}

func TestBackupBucket(t *testing.T) {
	const backups = "gcp:example-prod/buckets/backups"
	c := Context{BackupResources: []BackupResource{{Index: 0, Project: "example-prod", Kind: "buckets", Name: "backups"}}}
	run := func(bucket string, extra func(*world)) []finding.Judgment {
		t.Helper()
		w := &world{policies: map[string]string{"example-prod": `{}`}, lists: map[string]string{OpBuckets + " example-prod": "[" + bucket + "]"}}
		if extra != nil {
			extra(w)
		}
		return Judge(checked(t, projectRoot("none"), w, c), "asset", c)
	}
	// Disproved: a retention policy, said locked or not; versioning on,
	// with what it does not hold.
	j := one(t, run(bucketJSON("backups", "true", "inherited", `"retentionPolicy":{"retentionPeriod":"2592000","isLocked":true}`), nil), IDBackupBucketUnprotected, backups, disproved, "")
	if !strings.Contains(j.Excerpt, "30 days; it is locked") || !strings.Contains(j.Excerpt, "data.backups[0]") {
		t.Fatal(j.Excerpt)
	}
	j = one(t, run(bucketJSON("backups", "true", "inherited", `"versioning":{"enabled":true}`), nil), IDBackupBucketUnprotected, backups, disproved, "")
	if !strings.Contains(j.Excerpt, "a locked retention policy is what holds") {
		t.Fatal(j.Excerpt)
	}
	// Fires on neither field returned: an absent versioning is off and an
	// absent retention policy none (absentMeans).
	j = one(t, run(bucketJSON("backups", "true", "inherited", ""), nil), IDBackupBucketUnprotected, backups, fired, "")
	if !strings.Contains(j.Excerpt, "has versioning off and no retention policy; the soft-delete period was not returned") {
		t.Fatal(j.Excerpt)
	}
	// A present value of another shape stays unknown.
	for _, extra := range []string{`"versioning":"on"`, `"versioning":null`, `"versioning":{}`, `"retentionPolicy":"x"`, `"retentionPolicy":{"retentionPeriod":"[REDACTED:operator:4]"}`} {
		one(t, run(bucketJSON("backups", "true", "inherited", extra), nil), IDBackupBucketUnprotected, backups, abstained, reasonEvidence)
	}
	// Fires with the soft-delete period and the raise for a service
	// account that can delete objects.
	j = one(t, run(bucketJSON("backups", "true", "inherited", `"versioning":{"enabled":false},"softDeletePolicy":{"retentionDurationSeconds":"604800"}`), func(w *world) {
		w.policies["bucket backups"] = policyOf(bind("roles/storage.objectAdmin", "serviceAccount:app@example-prod.iam.gserviceaccount.com"),
			bind("roles/storage.objectAdmin", "serviceAccount:service-111@gcp-sa-storage.iam.gserviceaccount.com"))
	}), IDBackupBucketUnprotected, backups, fired, "")
	if !strings.Contains(j.Excerpt, "recovered for 7 days, if someone notices") || len(j.Attributes) != 1 || j.Attributes[0].Name != "workload_can_delete" ||
		!strings.Contains(j.Attributes[0].Ref.Excerpt, "app@example-prod") {
		t.Fatalf("%+v", j)
	}
	// A service agent alone does not raise it.
	j = one(t, run(bucketJSON("backups", "true", "inherited", `"versioning":{"enabled":false}`), func(w *world) {
		w.policies["bucket backups"] = policyOf(bind("roles/storage.objectAdmin", "serviceAccount:service-111@gcp-sa-storage.iam.gserviceaccount.com"))
	}), IDBackupBucketUnprotected, backups, fired, "")
	if len(j.Attributes) != 0 {
		t.Fatal(j.Attributes)
	}
	// Missing from a complete list, or from an incomplete one: abstains.
	one(t, run(bucketJSON("other", "true", "inherited", ""), nil), IDBackupBucketUnprotected, backups, abstained, reasonEvidence)
	one(t, run(bucketJSON("other", "true", "inherited", ""), func(w *world) {
		w.pops = map[string]*gate.Population{OpBuckets + " example-prod": {Incomplete: []string{"page_limit"}}}
	}), IDBackupBucketUnprotected, backups, abstained, "limit_reached")
	// Not applicable: no resource names a bucket under the root.
	js := Judge(checked(t, projectRoot("none"), &world{}, Context{}), "asset", Context{BackupResources: []BackupResource{{Project: "elsewhere-1", Kind: "buckets", Name: "b"}}})
	if len(verdicts(js, IDBackupBucketUnprotected)) != 0 {
		t.Fatal(verdicts(js, IDBackupBucketUnprotected))
	}
	// A bucket nobody declared never fires; the readout counts it.
	e := checked(t, projectRoot("none"), &world{lists: map[string]string{OpBuckets + " example-prod": "[" + bucketJSON("logs", "true", "inherited", "") + "]"}}, Context{})
	if len(verdicts(Judge(e, "asset", Context{}), IDBackupBucketUnprotected)) != 0 {
		t.Fatal("an undeclared bucket was judged")
	}
	if notes := Notes(e, "asset", Context{}); !slices.ContainsFunc(notes, func(n Note) bool {
		return n.Detail == "1 bucket has neither versioning nor a retention policy; none of them was declared as holding backups, so none was judged."
	}) {
		t.Fatalf("%+v", notes)
	}
	// An organization root whose walk did not return the project, read
	// whole: not this root's. Not whole: abstains.
	org := orgRoot("a-prod")
	oc := Context{BackupResources: []BackupResource{{Project: "b-prod", Kind: "buckets", Name: "x"}}}
	if js := Judge(checked(t, org, &world{}, oc), "root", oc); len(verdicts(js, IDBackupBucketUnprotected)) != 0 {
		t.Fatal(verdicts(js, IDBackupBucketUnprotected))
	}
	org.Projects.Complete = false
	one(t, Judge(checked(t, org, &world{}, oc), "root", oc), IDBackupBucketUnprotected, "gcp:b-prod/buckets/x", abstained, reasonInventory)
}

// Plan reads the project holding the declared backups right after
// data.matters_most.
func TestBackupTier(t *testing.T) {
	c := Context{MattersMost: []string{"d"}, Declared: map[string]string{"b": "cloud:gcp:b"},
		BackupResources: []BackupResource{{Project: "c", Kind: "sql", Name: "main"}}}
	sel := Select(orgRoot("a-team", "b", "c", "d"), "root", c)
	var got []string
	for _, p := range sel.Order {
		got = append(got, p.ID+":"+p.Basis)
	}
	if strings.Join(got, ", ") != "d:named in data.matters_most, c:holding the backups data.backups names, b:declared assets, a-team:the rest, by project id" {
		t.Fatal(got)
	}
}
