package gcp

import (
	"slices"
	"strings"
	"testing"

	"github.com/b87/scheck/internal/engagement/gate"
	"github.com/b87/scheck/internal/finding"
)

// The audit log rules (docs/spec/gcp-collector.md, "Audit logs").

const defaultFilterText = `NOT LOG_ID("cloudaudit.googleapis.com/activity") AND NOT LOG_ID("externalaudit.googleapis.com/activity") AND ` +
	`NOT LOG_ID("cloudaudit.googleapis.com/system_event") AND NOT LOG_ID("externalaudit.googleapis.com/system_event") AND ` +
	`NOT LOG_ID("cloudaudit.googleapis.com/access_transparency") AND NOT LOG_ID("externalaudit.googleapis.com/access_transparency")`

func auditPolicy(configs string) string {
	return `{"auditConfigs":[` + configs + `]}`
}

func TestAuditExemptedMember(t *testing.T) {
	exempt := auditPolicy(`{"service":"storage.googleapis.com","auditLogConfigs":[{"logType":"DATA_READ","exemptedMembers":["user:Eve@example.com"]},{"logType":"DATA_WRITE","exemptedMembers":["user:eve@example.com"]}]}`)
	key := "gcp:example-prod/auditConfigs/storage.googleapis.com/user:eve@example.com"
	run := func(parent, policy string) []finding.Judgment {
		w := &world{policies: map[string]string{"example-prod": policy}}
		return Judge(checked(t, projectRoot(parent), w, Context{}), "asset", Context{})
	}
	j := one(t, run("none", exempt), IDAuditExemptedMember, key, fired, "")
	if j.Excerpt != "user:eve@example.com is exempted from DATA_READ and DATA_WRITE audit logs for storage.googleapis.com on gcp:example-prod." {
		t.Fatal(j.Excerpt)
	}
	// Over the root: disproved with no parent and nothing exempted.
	one(t, run("none", auditPolicy(`{"service":"allServices","auditLogConfigs":[{"logType":"DATA_READ"}]}`)), IDAuditExemptedMember, "", disproved, "")
	// A project root with a parent fires but never disproves.
	one(t, run("organization", exempt), IDAuditExemptedMember, key, fired, "")
	one(t, run("organization", `{}`), IDAuditExemptedMember, "", abstained, reasonInherited)
	// The policy refused: abstains.
	w := &world{status: map[string]int{OpProjectIAM + " example-prod": 403}}
	one(t, Judge(checked(t, projectRoot("none"), w, Context{}), "asset", Context{}), IDAuditExemptedMember, "", abstained, "insufficient_permission:resourcemanager.projects.getIamPolicy")
	// An organization: the folder's exemption fires on the folder.
	org := orgRoot("a")
	w = &world{policies: map[string]string{"organization": `{}`, "folders/7": exempt, "a": `{}`}}
	js := Judge(checked(t, org, w, Context{}), "root", Context{})
	if j := one(t, js, IDAuditExemptedMember, "gcp:folders/7/auditConfigs/storage.googleapis.com/user:eve@example.com", fired, ""); j.Asset != "root" {
		t.Fatal(j.Asset)
	}
}

func TestDataAccessLogsOff(t *testing.T) {
	bucket := "[" + bucketJSON("exports", "true", "enforced", "") + "]"
	run := func(parent, policy string, extra func(*world)) []finding.Judgment {
		w := &world{policies: map[string]string{"example-prod": policy}, lists: map[string]string{OpBuckets + " example-prod": bucket}}
		if extra != nil {
			extra(w)
		}
		return Judge(checked(t, projectRoot(parent), w, Context{}), "asset", Context{})
	}
	j := one(t, run("none", `{}`, nil), IDDataAccessLogsOff, "gcp:example-prod", fired, "")
	if !strings.Contains(j.Excerpt, "holds 1 bucket") || !strings.Contains(j.Excerpt, "storage.googleapis.com") {
		t.Fatal(j.Excerpt)
	}
	one(t, run("none", auditPolicy(`{"service":"allServices","auditLogConfigs":[{"logType":"DATA_READ"}]}`), nil), IDDataAccessLogsOff, "gcp:example-prod", disproved, "")
	one(t, run("none", auditPolicy(`{"service":"storage.googleapis.com","auditLogConfigs":[{"logType":"DATA_READ"}]}`), nil), IDDataAccessLogsOff, "gcp:example-prod", disproved, "")
	// A Cloud SQL instance too: storage on alone is not enough.
	one(t, run("none", auditPolicy(`{"service":"storage.googleapis.com","auditLogConfigs":[{"logType":"DATA_READ"}]}`), func(w *world) {
		w.lists[OpSQLInstances+" example-prod"] = `[{"name":"main"}]`
	}), IDDataAccessLogsOff, "gcp:example-prod", fired, "")
	// A parent not read: abstains.
	one(t, run("folder", `{}`, nil), IDDataAccessLogsOff, "gcp:example-prod", abstained, reasonInherited)
	// No data read whole: nothing to judge; a list not read: abstains.
	if js := Judge(checked(t, projectRoot("none"), &world{policies: map[string]string{"example-prod": `{}`}}, Context{}), "asset", Context{}); len(verdicts(js, IDDataAccessLogsOff)) != 0 {
		t.Fatal(verdicts(js, IDDataAccessLogsOff))
	}
	w := &world{policies: map[string]string{"example-prod": `{}`}, status: map[string]int{OpBuckets + " example-prod": 403}}
	one(t, Judge(checked(t, projectRoot("none"), w, Context{}), "asset", Context{}), IDDataAccessLogsOff, "gcp:example-prod", abstained, "insufficient_permission:resourcemanager.projects.getIamPolicy")
	// Under an organization: enabled on the organization disproves; the
	// folder's policy refused leaves it undecided.
	org := orgRoot("a")
	org.Projects.Items[0].Parent = "folders/7"
	enabled := auditPolicy(`{"service":"allServices","auditLogConfigs":[{"logType":"DATA_READ"}]}`)
	w = &world{policies: map[string]string{"organization": enabled, "folders/7": `{}`, "a": `{}`}, lists: map[string]string{OpBuckets + " a": bucket}}
	one(t, Judge(checked(t, org, w, Context{}), "root", Context{}), IDDataAccessLogsOff, "gcp:a", disproved, "")
	w = &world{policies: map[string]string{"organization": `{}`, "a": `{}`}, lists: map[string]string{OpBuckets + " a": bucket}, status: map[string]int{OpFolderIAM + " 7": 403}}
	one(t, Judge(checked(t, org, w, Context{}), "root", Context{}), IDDataAccessLogsOff, "gcp:a", abstained, "insufficient_permission:resourcemanager.projects.getIamPolicy")
	w = &world{policies: map[string]string{"organization": `{}`, "folders/7": `{}`, "a": `{}`}, lists: map[string]string{OpBuckets + " a": bucket}}
	one(t, Judge(checked(t, org, w, Context{}), "root", Context{}), IDDataAccessLogsOff, "gcp:a", fired, "")
}

func TestFilterReader(t *testing.T) {
	for filter, want := range map[string]match{
		`LOG_ID("cloudaudit.googleapis.com/data_access")`:                                      matchData,
		`LOG_ID("cloudaudit.googleapis.com/data_access") AND resource.type="gcs_bucket"`:       matchData,
		`logName:"cloudaudit.googleapis.com"`:                                                  matchData,
		`logName="projects/other/logs/cloudaudit.googleapis.com%2Fdata_access"`:                matchUnknown,
		`logName="projects/other/logs/syslog"`:                                                 matchUnknown,
		`protoPayload.@type="type.googleapis.com/google.cloud.audit.AuditLog"`:                 matchData,
		`logName="projects/p/logs/cloudaudit.googleapis.com%2Fdata_access" AND severity<ERROR`: matchData,
		`LOG_ID("stdout")`: matchNone,
		`logName="projects/p/logs/syslog" AND resource.type="gce_instance"`:         matchNone,
		`resource.type="gcs_bucket"`:                                                matchUnknown,
		`LOG_ID("cloudaudit.googleapis.com/data_access") OR LOG_ID("stdout")`:       matchUnknown,
		`(LOG_ID("cloudaudit.googleapis.com/data_access"))`:                         matchUnknown,
		`NOT LOG_ID("stdout")`:                                                      matchUnknown,
		`LOG_ID("cloudaudit.googleapis.com/activity")`:                              matchUnknown,
		`sample(insertId, 0.5) AND LOG_ID("cloudaudit.googleapis.com/data_access")`: matchUnknown,
		`LOG_ID("x") [REDACTED:operator:4]`:                                         matchUnknown,
	} {
		if got := exclusionMatch("p", filter); got != want {
			t.Errorf("%s: %d, want %d", filter, got, want)
		}
	}
	for filter, want := range map[string][2]bool{
		defaultFilterText: {false, true},
		"":                {false, true},
		defaultFilterText + ` AND NOT LOG_ID("cloudaudit.googleapis.com/data_access")`: {true, true},
		defaultFilterText + ` AND NOT LOG_ID("stdout")`:                                {false, false},
		`resource.type="gce_instance"`:                                                 {false, false},
	} {
		if d, k := defaultFilter(filter); d != want[0] || k != want[1] {
			t.Errorf("%s: %v %v", filter, d, k)
		}
	}
}

func TestAuditLogsExcluded(t *testing.T) {
	sink := func(name, filter, disabled, exclusions string) string {
		s := `{"name":"` + name + `","filter":` + quote(filter)
		if disabled != "" {
			s += `,"disabled":` + disabled
		}
		if exclusions != "" {
			s += `,"exclusions":[` + exclusions + `]`
		}
		return s + `}`
	}
	excl := func(name, filter, disabled string) string {
		s := `{"name":"` + name + `","filter":` + quote(filter)
		if disabled != "" {
			s += `,"disabled":` + disabled
		}
		return s + `}`
	}
	required := sink("_Required", `LOG_ID("cloudaudit.googleapis.com/activity") OR LOG_ID("externalaudit.googleapis.com/activity")`, "false", "")
	run := func(sinks, exclusions string, extra func(*world)) []finding.Judgment {
		w := &world{policies: map[string]string{"example-prod": `{}`}, lists: map[string]string{OpLoggingSinks + " example-prod": "[" + sinks + "]",
			OpLoggingExclusions + " example-prod": "[" + exclusions + "]"}}
		if extra != nil {
			extra(w)
		}
		return Judge(checked(t, projectRoot("none"), w, Context{}), "asset", Context{})
	}
	const def, onDef, proj = "gcp:example-prod/sinks/_default", "gcp:example-prod/sinks/_default/exclusions/drop-reads", "gcp:example-prod/exclusions/drop-reads"
	dropReads := `LOG_ID("cloudaudit.googleapis.com/data_access") AND resource.type="gcs_bucket"`
	// Fires: an enabled exclusion on the _Default sink matching Data
	// Access logs; the _Default sink itself, enabled with Google's filter,
	// is disproved.
	js := run(required+","+sink("_Default", defaultFilterText, "false", excl("drop-reads", dropReads, "false")), "", nil)
	j := one(t, js, IDAuditLogsExcluded, onDef, fired, "")
	if !strings.Contains(j.Excerpt, "is enabled and matches Data Access audit logs") {
		t.Fatal(j.Excerpt)
	}
	one(t, js, IDAuditLogsExcluded, def, disproved, "")
	// The same exclusion on the project's list is judged once, as the sink's.
	js = run(required+","+sink("_Default", defaultFilterText, "false", excl("drop-reads", dropReads, "false")), excl("drop-reads", dropReads, "false"), nil)
	if _, dup := verdicts(js, IDAuditLogsExcluded)[proj]; dup {
		t.Fatal("judged twice")
	}
	// A project-level exclusion; another enabled sink keeping everything
	// disproves it; one with an unrecognized filter leaves it undecided.
	js = run(required+","+sink("_Default", defaultFilterText, "false", ""), excl("drop-reads", dropReads, "false"), nil)
	one(t, js, IDAuditLogsExcluded, proj, fired, "")
	j = one(t, run(required+","+sink("_Default", defaultFilterText, "false", "")+","+sink("archive", "", "false", ""), excl("drop-reads", dropReads, "false"), nil), IDAuditLogsExcluded, proj, disproved, "")
	if !strings.Contains(j.Excerpt, "archive") {
		t.Fatal(j.Excerpt)
	}
	one(t, run(required+","+sink("_Default", defaultFilterText, "false", "")+","+sink("bq", `resource.type="gce_instance"`, "false", ""), excl("drop-reads", dropReads, "false"), nil),
		IDAuditLogsExcluded, proj, abstained, reasonFilter)
	// A sink keeping only some Data Access logs never disproves; one
	// keeping all of them does.
	one(t, run(required+","+sink("_Default", defaultFilterText, "false", "")+","+sink("some", `LOG_ID("cloudaudit.googleapis.com/data_access") AND resource.type="cloudsql_database"`, "false", ""), excl("drop-reads", dropReads, "false"), nil),
		IDAuditLogsExcluded, proj, abstained, reasonFilter)
	one(t, run(required+","+sink("_Default", defaultFilterText, "false", "")+","+sink("all", `LOG_ID("cloudaudit.googleapis.com/data_access")`, "false", ""), excl("drop-reads", dropReads, "false"), nil),
		IDAuditLogsExcluded, proj, disproved, "")
	// A keeping sink whose own disabled is absent is enabled
	// (absentMeans), and disproves; one whose disabled is not a boolean
	// leaves it undecided.
	one(t, run(required+","+sink("_Default", defaultFilterText, "false", "")+","+sink("all", "", "", ""), excl("drop-reads", dropReads, "false"), nil),
		IDAuditLogsExcluded, proj, disproved, "")
	one(t, run(required+","+sink("_Default", defaultFilterText, "false", "")+","+sink("all", "", `"no"`, ""), excl("drop-reads", dropReads, "false"), nil),
		IDAuditLogsExcluded, proj, abstained, reasonFilter)
	// A sink keeping another project's Data Access log keeps none of this
	// project's: the exclusion is not disproved.
	other := `logName="projects/some-other-project/logs/cloudaudit.googleapis.com%2Fdata_access"`
	one(t, run(required+","+sink("_Default", defaultFilterText, "false", "")+","+sink("elsewhere", other, "false", ""), excl("drop-reads", dropReads, "false"), nil),
		IDAuditLogsExcluded, proj, abstained, reasonFilter)
	// The same sink naming this project's log disproves it.
	one(t, run(required+","+sink("_Default", defaultFilterText, "false", "")+","+sink("here", strings.ReplaceAll(other, "some-other-project", "example-prod"), "false", ""), excl("drop-reads", dropReads, "false"), nil),
		IDAuditLogsExcluded, proj, disproved, "")
	// Disabled, restricted to non-audit logs, or not recognized.
	one(t, run(required+","+sink("_Default", defaultFilterText, "false", ""), excl("drop-reads", dropReads, "true"), nil), IDAuditLogsExcluded, proj, disproved, "")
	one(t, run(required+","+sink("_Default", defaultFilterText, "false", ""), excl("drop-reads", `LOG_ID("stdout")`, "false"), nil), IDAuditLogsExcluded, proj, disproved, "")
	one(t, run(required+","+sink("_Default", defaultFilterText, "false", ""), excl("drop-reads", `resource.type="gcs_bucket"`, "false"), nil), IDAuditLogsExcluded, proj, abstained, reasonFilter)
	// An absent disabled is enabled (absentMeans): the exclusion fires and
	// the _Default sink with Google's filter is disproved. A disabled that
	// is not a boolean stays unknown.
	j = one(t, run(required+","+sink("_Default", defaultFilterText, "false", ""), excl("drop-reads", dropReads, ""), nil), IDAuditLogsExcluded, proj, fired, "")
	if !strings.Contains(j.Excerpt, "is enabled and matches Data Access audit logs") {
		t.Fatal(j.Excerpt)
	}
	one(t, run(required+","+sink("_Default", defaultFilterText, "", ""), "", nil), IDAuditLogsExcluded, def, disproved, "")
	one(t, run(required+","+sink("_Default", defaultFilterText, "false", ""), excl("drop-reads", dropReads, "null"), nil), IDAuditLogsExcluded, proj, abstained, reasonFilter)
	one(t, run(required+","+sink("_Default", defaultFilterText, `"yes"`, ""), "", nil), IDAuditLogsExcluded, def, abstained, reasonEvidence)
	// An absent filter is not read as empty: on the _Default sink, or on
	// a sink that would keep the logs.
	one(t, run(required+`,{"name":"_Default","disabled":false}`, "", nil), IDAuditLogsExcluded, def, abstained, reasonEvidence)
	one(t, run(required+","+sink("_Default", defaultFilterText, "false", "")+`,{"name":"archive","disabled":false}`, excl("drop-reads", dropReads, "false"), nil),
		IDAuditLogsExcluded, proj, abstained, reasonFilter)
	// The _Default sink disabled, or edited to drop Data Access logs.
	one(t, run(required+","+sink("_Default", defaultFilterText, "true", ""), "", nil), IDAuditLogsExcluded, def, fired, "")
	one(t, run(required+","+sink("_Default", defaultFilterText+` AND NOT LOG_ID("cloudaudit.googleapis.com/data_access")`, "", ""), "", nil), IDAuditLogsExcluded, def, fired, "")
	one(t, run(required+","+sink("_Default", `severity>=ERROR`, "false", ""), "", nil), IDAuditLogsExcluded, def, abstained, reasonFilter)
	// A sink list cut: what was seen fires, the list abstains.
	js = run(required+","+sink("_Default", defaultFilterText, "true", ""), "", func(w *world) {
		w.pops = map[string]*gate.Population{OpLoggingSinks + " example-prod": {Incomplete: []string{"page_limit"}}}
	})
	one(t, js, IDAuditLogsExcluded, def, fired, "")
	one(t, js, IDAuditLogsExcluded, "gcp:example-prod/sinks", abstained, "limit_reached")
	// Logging off in the project: that family abstains, nothing else.
	js = run("", "", func(w *world) {
		w.status = map[string]int{OpLoggingSinks + " example-prod": 403, OpLoggingExclusions + " example-prod": 403}
		w.reasons = map[string]string{OpLoggingSinks + " example-prod": "unavailable:api_disabled", OpLoggingExclusions + " example-prod": "unavailable:api_disabled"}
	})
	one(t, js, IDAuditLogsExcluded, "gcp:example-prod/sinks", abstained, "unavailable:api_disabled")
	one(t, js, IDPublicBinding, "gcp:example-prod", disproved, "")
	if slices.ContainsFunc(js, func(j finding.Judgment) bool { return j.ID == IDAuditLogsExcluded && j.Verdict != abstained }) {
		t.Fatal("decided over an unread family")
	}
}

func quote(s string) string {
	return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
}
