package openprovider

import (
	"reflect"
	"testing"

	"github.com/libdns/openprovider/client"
)

func TestReconcile(t *testing.T) {
	a := client.APIRecord{Name: "www", Type: "A", TTL: 600, Value: "192.0.2.1"}
	b, c := a, a
	b.Value = "192.0.2.2"
	c.Value = "192.0.2.3"
	current := []client.APIRecord{a, b, {Name: "www", Type: "TXT", Value: "keep"}}
	for _, tc := range []struct {
		name    string
		want    []client.APIRecord
		changes client.RecordUpdates
	}{
		{"reordered", []client.APIRecord{b, a}, client.RecordUpdates{}},
		{"reserve later match", []client.APIRecord{c, a}, client.RecordUpdates{Update: []client.RecordUpdate{{OriginalRecord: b, Record: c}}}},
		{"shrink", []client.APIRecord{b}, client.RecordUpdates{Remove: []client.APIRecord{a}}},
		{"grow", []client.APIRecord{c, b, a}, client.RecordUpdates{Add: []client.APIRecord{c}}},
		{"empty", nil, client.RecordUpdates{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := reconcile(current, tc.want); !reflect.DeepEqual(got, tc.changes) {
				t.Fatalf("got %+v, want %+v", got, tc.changes)
			}
		})
	}
}
