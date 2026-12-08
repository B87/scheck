// Package ports is the one table of the network services scheck treats as
// remote administration or as a database, by port and protocol. The host
// rules R1 and R6 (internal/engagement/rules) and the GCP firewall rules
// (internal/collector/gcp) read it, so a port added for one is added for
// both (docs/spec/gcp-collector.md, "Shared rules", "Versioned data"). It
// holds data only: which program owns a port, how a host finds it and what
// a finding says to do stay with each reader. A leaf: the standard library
// only.
package ports

import "slices"

// Version identifies the table. A reader's own table version composes it,
// so a change here changes theirs.
const Version = "ports:2026-12-08"

// Service is one row: a stable key the readers index by, the name a
// finding prints, the transport protocol and the ports it is known on.
// Unauthenticated marks a service with no sign-in by default.
type Service struct {
	Key             string
	Name            string
	Proto           string
	Ports           []int
	Unauthenticated bool
}

// admin are the remote-administration services, in the order R6 matches
// them (first match wins: 2375 before 2376, 10250 before 10255). Jupyter
// has no fixed port: a host finds it by its process, a firewall rule never.
var admin = []Service{
	{Key: "docker", Name: "Docker Engine API without TLS", Proto: "tcp", Ports: []int{2375}, Unauthenticated: true},
	{Key: "docker_tls", Name: "Docker Engine API (TLS; whether client certificates are required was not read)", Proto: "tcp", Ports: []int{2376}},
	{Key: "etcd", Name: "etcd client port (no sign-in by default; holds cluster secrets)", Proto: "tcp", Ports: []int{2379}, Unauthenticated: true},
	{Key: "kubelet", Name: "kubelet", Proto: "tcp", Ports: []int{10250}},
	{Key: "kubelet_readonly", Name: "kubelet read-only port (no sign-in at all)", Proto: "tcp", Ports: []int{10255}, Unauthenticated: true},
	{Key: "telnet", Name: "Telnet (a login in clear text)", Proto: "tcp", Ports: []int{23}},
	{Key: "ftp", Name: "FTP (a login in clear text)", Proto: "tcp", Ports: []int{21}},
	{Key: "smb", Name: "SMB file sharing", Proto: "tcp", Ports: []int{445, 139}},
	{Key: "rdp", Name: "Remote Desktop (RDP)", Proto: "tcp", Ports: []int{3389}},
	{Key: "vnc", Name: "VNC remote desktop", Proto: "tcp", Ports: []int{5900, 5901, 5902, 5903, 5904, 5905, 5906, 5907, 5908, 5909}},
	{Key: "jupyter", Name: "Jupyter (often started with an empty token)", Proto: "tcp"},
	{Key: "snmp", Name: "SNMP", Proto: "udp", Ports: []int{161}},
	{Key: "rabbitmq_management", Name: "RabbitMQ management", Proto: "tcp", Ports: []int{15672}},
}

// databases are the data stores, by the ports they listen on by default.
var databases = []Service{
	{Key: "postgres", Name: "PostgreSQL", Proto: "tcp", Ports: []int{5432}},
	{Key: "mysql", Name: "MySQL or MariaDB", Proto: "tcp", Ports: []int{3306, 33060}},
	{Key: "redis", Name: "Redis or Valkey", Proto: "tcp", Ports: []int{6379}},
	{Key: "mongodb", Name: "MongoDB", Proto: "tcp", Ports: []int{27017}},
	{Key: "memcached", Name: "Memcached", Proto: "tcp", Ports: []int{11211}},
	{Key: "clickhouse", Name: "ClickHouse", Proto: "tcp", Ports: []int{8123, 9000}},
	{Key: "influxdb", Name: "InfluxDB", Proto: "tcp", Ports: []int{8086}},
	{Key: "couchdb", Name: "CouchDB", Proto: "tcp", Ports: []int{5984}},
	{Key: "elasticsearch", Name: "Elasticsearch or OpenSearch", Proto: "tcp", Ports: []int{9200, 9300}},
}

// Admin is the remote-administration table, in match order; a caller may
// keep the copy.
func Admin() []Service { return clone(admin) }

// Databases is the database table; a caller may keep the copy.
func Databases() []Service { return clone(databases) }

// Lookup is the row with key, from either table; the zero Service when
// there is none.
func Lookup(key string) Service {
	for _, s := range slices.Concat(admin, databases) {
		if s.Key == key {
			s.Ports = slices.Clone(s.Ports)
			return s
		}
	}
	return Service{}
}

func clone(in []Service) []Service {
	out := make([]Service, len(in))
	for i, s := range in {
		s.Ports = slices.Clone(s.Ports)
		out[i] = s
	}
	return out
}
