package rules

import (
	"slices"
	"testing"

	sharedports "github.com/b87/scheck/internal/ports"
)

// Every row of R1's and R6's tables names a row of the shared table, and
// what they read from it is what they read before the table was shared.
func TestTablesKeyIntoTheSharedPorts(t *testing.T) {
	for _, d := range databases {
		if !slices.ContainsFunc(sharedports.Databases(), func(x sharedports.Service) bool { return x.Key == d.key }) {
			t.Fatalf("database %s: no shared row %q", d.process, d.key)
		}
	}
	for _, s := range sensitiveRows {
		if !slices.ContainsFunc(sharedports.Admin(), func(x sharedports.Service) bool { return x.Key == s.key }) {
			t.Fatalf("sensitive row %q is not in the shared admin table", s.key)
		}
	}
	if len(sensitiveServices) != len(sharedports.Admin()) {
		t.Fatalf("R6 has %d rows, the shared table %d", len(sensitiveServices), len(sharedports.Admin()))
	}
	if want := []int{5432, 3306, 33060, 6379, 27017, 11211, 8123, 9000, 8086, 5984, 9200, 9300}; !slices.Equal(tablePorts, want) {
		t.Fatalf("tablePorts %v", tablePorts)
	}
	for _, s := range sensitiveServices {
		if s.class == "" || s.proto == "" {
			t.Fatalf("%+v", s)
		}
	}
}
