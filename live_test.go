package noderings

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/libdns/libdns"
)

// TestLive runs against the real API when NODERINGS_API_TOKEN and
// NODERINGS_TEST_ZONE (a zone the token manages) are set. It creates and
// removes two TXT values under _libdns-test.
func TestLive(t *testing.T) {
	zone := os.Getenv("NODERINGS_TEST_ZONE")
	if os.Getenv(EnvAPIToken) == "" || zone == "" {
		t.Skip("set NODERINGS_API_TOKEN and NODERINGS_TEST_ZONE to run")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	p := &Provider{}
	recs := []libdns.Record{
		libdns.TXT{Name: "_libdns-test", TTL: 60 * time.Second, Text: "value-one"},
		libdns.TXT{Name: "_libdns-test", TTL: 60 * time.Second, Text: "value-two"},
	}
	added, err := p.AppendRecords(ctx, zone, recs)
	if err != nil {
		t.Fatal(err)
	}
	if len(added) != 2 {
		t.Fatalf("added %v", added)
	}
	t.Cleanup(func() {
		_, _ = p.DeleteRecords(context.Background(), zone, []libdns.Record{libdns.RR{Name: "_libdns-test", Type: "TXT"}})
	})

	all, err := p.GetRecords(ctx, zone)
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, r := range all {
		if txt, ok := r.(libdns.TXT); ok && txt.Name == "_libdns-test" {
			found++
		}
	}
	if found != 2 {
		t.Fatalf("want 2 TXT values, found %d", found)
	}

	deleted, err := p.DeleteRecords(ctx, zone, recs[:1])
	if err != nil || len(deleted) != 1 {
		t.Fatalf("delete one: %v %v", deleted, err)
	}
	deleted, err = p.DeleteRecords(ctx, zone, recs[1:])
	if err != nil || len(deleted) != 1 {
		t.Fatalf("delete two: %v %v", deleted, err)
	}
}
