package gcp

import (
	"strings"

	"github.com/b87/scheck/internal/finding"
)

// The Cloud SQL rules over a project's instance list
// (docs/spec/gcp-collector.md, "Cloud SQL"). Every field they read is
// unknown when absent: none of them is pinned in the recognized-absence
// table yet, so an instance that leaves one out abstains.

const (
	IDSQLPublicAuthorizedNetworks = "gcp.sql_public_authorized_networks"
	IDSQLSSLNotRequired           = "gcp.sql_ssl_not_required"
	IDSQLBackupsDisabled          = "gcp.sql_backups_disabled"
)

func init() {
	finding.Register(finding.Def{ID: IDSQLPublicAuthorizedNetworks, Title: "A Cloud SQL database accepts connections from a wide range of the internet", Category: finding.CategoryNetwork,
		Area: finding.AreaCloud, Exposure: finding.NotExposure, Subject: "sql_instance", Judges: "Cloud SQL databases open to a wide range of the internet",
		BaseSeverity: finding.SevHigh, Ceiling: finding.SevHigh,
		CeilingWhy:  "capped at high: the database's own sign-in was not read, so scheck cannot say anyone can use this now.",
		Impact:      "Anyone on the internet can try to sign in to this database directly. Its database passwords are the only protection; a guessed, reused or leaked one gives the data.",
		Remediation: finding.Remediation{Summary: "Remove the wide authorized network. Connect through the Cloud SQL Auth Proxy or connectors, which check Google Cloud permissions before any database password, or give the instance a private address only."}})
	finding.Register(finding.Def{ID: IDSQLSSLNotRequired, Title: "A Cloud SQL database accepts unencrypted connections", Category: finding.CategoryNetwork,
		Area: finding.AreaCloud, Exposure: finding.NotExposure, Subject: "sql_instance", Judges: "Cloud SQL databases that accept unencrypted connections",
		BaseSeverity: finding.SevLow,
		Attributes: []finding.AttributeRaise{{Name: "public_ip_direct", Delta: +1,
			Why: "The database has a public address that authorized networks can reach directly, so this ranks one step higher."}},
		Impact:      "Connections that do not go through the Cloud SQL Auth Proxy may send the database password and the data unencrypted, readable by anyone on the network path.",
		Remediation: finding.Remediation{Summary: "Set the instance to require encrypted connections (`ENCRYPTED_ONLY`). Connections through the Auth Proxy are already encrypted; this protects direct ones."}})
	finding.Register(finding.Def{ID: IDSQLBackupsDisabled, Title: "Automated backups are off for a Cloud SQL database", Category: "integrity",
		Area: finding.AreaData, Exposure: finding.NotExposure, Subject: "sql_instance", Judges: "automated backups of Cloud SQL databases",
		BaseSeverity: finding.SevMedium, ReadsDeclarations: true,
		Impact: "If this database's data is deleted, corrupted, or encrypted by an attacker, Google Cloud has no automated copy to restore it from.",
		Remediation: finding.Remediation{Summary: "Turn on automated backups and point-in-time recovery. Turn on deletion protection: deleting an instance also deletes its automated backups unless you choose to keep them. " +
			"If you also export dumps, keep them in another project, so that one compromised Owner cannot delete both."}})
}

// SQLInstance is one Cloud SQL instance, as read. A field nil or false in
// its Has flag was absent or of a shape scheck does not read.
type SQLInstance struct {
	Name string `json:"name"`
	Type string `json:"instance_type,omitempty"`
	// HasIPConfig says settings.ipConfiguration was present.
	HasIPConfig bool  `json:"has_ip_configuration"`
	IPv4        *bool `json:"ipv4_enabled,omitempty"`
	// HasNetworks says authorizedNetworks was present; it is not pinned
	// as empty when absent.
	HasNetworks bool     `json:"has_authorized_networks"`
	Networks    []string `json:"authorized_networks,omitempty"`
	SSLMode     string   `json:"ssl_mode,omitempty"`
	RequireSSL  *bool    `json:"require_ssl,omitempty"`
	Private     bool     `json:"private_network,omitempty"`
	// HasBackup says settings.backupConfiguration was present.
	HasBackup          bool  `json:"has_backup_configuration"`
	Backups            *bool `json:"backups_enabled,omitempty"`
	PITR               *bool `json:"point_in_time_recovery,omitempty"`
	DeletionProtection *bool `json:"deletion_protection,omitempty"`
	// Unrecognized says a read field was of a shape scheck does not read.
	Unrecognized bool `json:"unrecognized,omitempty"`
}

func decodeSQLInstance(it map[string]any) (SQLInstance, bool) {
	n, ok := name(it)
	if !ok {
		return SQLInstance{}, false
	}
	s := SQLInstance{Name: n}
	s.Type, _ = it["instanceType"].(string)
	settings, present := object(it, "settings")
	if present && settings == nil {
		s.Unrecognized = true
	}
	s.DeletionProtection = boolean(settings, "deletionProtectionEnabled")
	ip, present := object(settings, "ipConfiguration")
	s.HasIPConfig = ip != nil
	s.Unrecognized = s.Unrecognized || present && ip == nil
	if ip != nil {
		s.IPv4 = boolean(ip, "ipv4Enabled")
		s.SSLMode, _ = ip["sslMode"].(string)
		s.RequireSSL = boolean(ip, "requireSsl")
		pn, _ := ip["privateNetwork"].(string)
		s.Private = pn != ""
		if v, has := ip["authorizedNetworks"]; has {
			s.HasNetworks = true
			arr, ok := v.([]any)
			if !ok {
				s.Unrecognized = true
			}
			for _, raw := range arr {
				obj, _ := raw.(map[string]any)
				value, ok := obj["value"].(string)
				if !ok || value == "" || strings.Contains(value, "[REDACTED:") {
					s.Unrecognized = true
					continue
				}
				s.Networks = append(s.Networks, value)
			}
		}
	}
	b, present := object(settings, "backupConfiguration")
	s.HasBackup = b != nil
	s.Unrecognized = s.Unrecognized || present && b == nil
	if b != nil {
		s.Backups, s.PITR = boolean(b, "enabled"), boolean(b, "pointInTimeRecoveryEnabled")
	}
	return s, true
}

// sqlJudgments are the three Cloud SQL rules over every project read: one
// per instance, and one abstention on a list not read whole.
func sqlJudgments(e Evidence, asset string, c Context) []finding.Judgment {
	var out []finding.Judgment
	if e.Check == nil {
		return out
	}
	for _, p := range e.Check.Projects {
		owner := c.owner(p.ID, asset)
		reads := requestIDs(p.SQL.Reads)
		if !p.SQL.Complete {
			text := "The Cloud SQL instance list of " + p.ID + " was not read whole."
			if !p.SQL.Read() {
				text = "The Cloud SQL instances of " + p.ID + " were not read."
			}
			for _, id := range []string{IDSQLPublicAuthorizedNetworks, IDSQLSSLNotRequired, IDSQLBackupsDisabled} {
				out = append(out, finding.Judgment{ID: id, Asset: owner, Subject: subjectList(p.ID, "sql", "sql_instance", "Cloud SQL instances of "+p.ID),
					Verdict: abstained, Reason: p.SQL.Reason(e.Check.Cut), Reads: reads, NotChecked: []string{text}})
			}
		}
		for _, s := range p.SQL.Items {
			subject := finding.Subject{Kind: "sql_instance", Key: "gcp:" + p.ID + "/sql/" + s.Name, Label: s.Name + " in " + p.ID}
			mk := func(id string) finding.Judgment {
				return finding.Judgment{ID: id, Asset: owner, Subject: subject, Verdict: abstained, Reason: reasonEvidence, Reads: reads}
			}
			out = append(out, sqlPublic(mk(IDSQLPublicAuthorizedNetworks), s), sqlSSL(mk(IDSQLSSLNotRequired), s), sqlBackups(mk(IDSQLBackupsDisabled), s, c.Backups))
		}
	}
	return out
}

func sqlPublic(j finding.Judgment, s SQLInstance) finding.Judgment {
	switch {
	case !s.HasIPConfig:
		j.NotChecked = []string{s.Name + "'s network settings were not returned."}
		return j
	case s.IPv4 == nil:
		j.NotChecked = []string{"Whether " + s.Name + " has a public IPv4 address was not returned (an absent value is not read as off until the live test pins it)."}
		return j
	case !*s.IPv4:
		j.Verdict, j.Reason, j.Excerpt = disproved, "", s.Name+" has no public IPv4 address (ipv4Enabled is false)."
		return j
	case !s.HasNetworks:
		j.NotChecked = []string{s.Name + " has a public IPv4 address, and its authorized networks were not returned (an absent list is not read as empty until the live test pins it)."}
		return j
	}
	var wide, narrow []string
	unsure := s.Unrecognized
	for _, n := range s.Networks {
		p, ok := sourceRange(n)
		switch {
		case !ok:
			unsure = true
		case wideRange(p):
			wide = append(wide, n)
		default:
			narrow = append(narrow, n)
		}
	}
	ssl := "whether it requires encrypted connections was not returned"
	switch {
	case s.SSLMode == "ENCRYPTED_ONLY" || s.SSLMode == "TRUSTED_CLIENT_CERTIFICATE_REQUIRED":
		ssl = "it requires encrypted connections (" + s.SSLMode + ")"
	case s.SSLMode == "ALLOW_UNENCRYPTED_AND_ENCRYPTED" || s.SSLMode == "" && s.RequireSSL != nil && !*s.RequireSSL:
		ssl = "it also accepts unencrypted connections"
	}
	switch {
	case len(wide) > 0:
		j.Verdict, j.Reason = fired, ""
		j.Excerpt = s.Name + " has a public IPv4 address and lets " + strings.Join(wide, ", ") + " connect directly; " + ssl + "."
		j.NotChecked = []string{"Who can sign in to the database, and with which passwords, was not read."}
	case unsure:
		j.NotChecked = []string{"An authorized network of " + s.Name + " was not recognized."}
	case len(narrow) == 0:
		j.Verdict, j.Reason = disproved, ""
		j.Excerpt = s.Name + " has a public IPv4 address and no authorized network: it is reached only through the Cloud SQL Auth Proxy or connectors, which check Google Cloud permissions first."
	default:
		j.Verdict, j.Reason = disproved, ""
		j.Excerpt = s.Name + " has a public IPv4 address; these addresses can connect directly: " + strings.Join(narrow, ", ") + ". None is a public range of /8 or shorter."
	}
	return j
}

func sqlSSL(j finding.Judgment, s SQLInstance) finding.Judgment {
	if !s.HasIPConfig {
		j.NotChecked = []string{s.Name + "'s network settings were not returned."}
		return j
	}
	switch {
	case s.SSLMode == "ALLOW_UNENCRYPTED_AND_ENCRYPTED":
		j.Verdict, j.Reason, j.Excerpt = fired, "", s.Name+" accepts unencrypted connections (sslMode ALLOW_UNENCRYPTED_AND_ENCRYPTED)."
	case s.SSLMode == "" && s.RequireSSL != nil && !*s.RequireSSL:
		j.Verdict, j.Reason, j.Excerpt = fired, "", s.Name+" accepts unencrypted connections (no sslMode, and the legacy requireSsl is false)."
	case s.SSLMode == "ENCRYPTED_ONLY" || s.SSLMode == "TRUSTED_CLIENT_CERTIFICATE_REQUIRED":
		j.Verdict, j.Reason, j.Excerpt = disproved, "", s.Name+" requires encrypted connections (sslMode "+s.SSLMode+")."
	case s.SSLMode == "" && s.RequireSSL != nil:
		j.NotChecked = []string{s.Name + " returned only the legacy requireSsl setting, which scheck does not yet read as requiring encryption."}
	case s.SSLMode == "":
		j.NotChecked = []string{"Neither sslMode nor requireSsl was returned for " + s.Name + "."}
	default:
		j.NotChecked = []string{s.Name + "'s sslMode was not recognized."}
	}
	if j.Verdict == fired && s.IPv4 != nil && *s.IPv4 && len(s.Networks) > 0 {
		j.Attributes = []finding.Attribute{{Name: "public_ip_direct", Ref: finding.Ref{Excerpt: s.Name + " has a public IPv4 address and authorized networks (" + strings.Join(s.Networks, ", ") + ")"}}}
	}
	return j
}

func sqlBackups(j finding.Judgment, s SQLInstance, declared []string) finding.Judgment {
	extra := func() string {
		var parts []string
		if s.PITR != nil && !*s.PITR {
			parts = append(parts, "point-in-time recovery is off")
		}
		switch {
		case s.DeletionProtection == nil:
			parts = append(parts, "whether deletion protection is on was not returned")
		case !*s.DeletionProtection:
			parts = append(parts, "deletion protection is off")
		}
		if len(parts) == 0 {
			return ""
		}
		return " Also: " + strings.Join(parts, "; ") + "."
	}
	switch {
	case s.Type == "READ_REPLICA_INSTANCE":
		j.Verdict, j.Reason, j.Excerpt = disproved, "", s.Name+" is a read replica; its primary's backups are what count."
	case s.Type != "CLOUD_SQL_INSTANCE":
		j.NotChecked = []string{"The kind of instance " + s.Name + " is (primary or replica) was not recognized."}
	case !s.HasBackup:
		j.NotChecked = []string{s.Name + "'s backup settings were not returned; that is never read as backups off."}
	case s.Backups == nil:
		j.NotChecked = []string{"Whether automated backups are on for " + s.Name + " was not returned."}
	case !*s.Backups:
		j.Verdict, j.Reason, j.Excerpt = fired, "", s.Name+" is a primary instance with automated backups off."+extra()
		if len(declared) > 0 {
			// A declaration is shown, never read as a backup of this
			// instance (docs/spec/gcp-collector.md, "Cloud SQL").
			j.Excerpt += " You declared backups at " + strings.Join(declared, "; ") + " (not verified)."
		}
		j.NotChecked = []string{"Backups you make another way (exports, dumps) were not read; whether a backup restores was not tested."}
	default:
		j.Verdict, j.Reason, j.Excerpt = disproved, "", s.Name+" has automated backups on."+extra()
	}
	return j
}
