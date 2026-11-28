//go:build live

package muumuu

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"testing"
	"time"

	"github.com/libdns/libdns"
)

// TestLive runs a create, read and delete round trip against the real Muumuu
// Domain API.
//
// It runs only when the environment variables MUUMUU_PAT and MUUMUU_TEST_ZONE
// are set. Example:
//
//	MUUMUU_PAT=... MUUMUU_TEST_ZONE=example.com go test -tags live -run TestLive ./...
//
// The records it creates are named _libdns-test-<random> and are always
// removed at the end.
func TestLive(t *testing.T) {
	token, zone := os.Getenv("MUUMUU_PAT"), os.Getenv("MUUMUU_TEST_ZONE")
	if token == "" || zone == "" {
		t.Skip("MUUMUU_PAT and MUUMUU_TEST_ZONE are required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	p := &Provider{APIToken: token}

	buf := make([]byte, 4)
	if _, err := rand.Read(buf); err != nil {
		t.Fatal(err)
	}
	name := "_libdns-test-" + hex.EncodeToString(buf)
	a, b := libdns.TXT{Name: name, Text: "libdns-muumuu live test a"}, libdns.TXT{Name: name, Text: "libdns-muumuu live test b"}

	t.Cleanup(func() {
		// Do not leave records with this name behind, even on failure.
		if _, err := p.DeleteRecords(context.Background(), zone, []libdns.Record{libdns.RR{Name: name, Type: "TXT"}}); err != nil {
			t.Errorf("cleanup failed (remove %s manually): %v", name, err)
		}
	})

	if _, err := p.AppendRecords(ctx, zone, []libdns.Record{a, b}); err != nil {
		t.Fatalf("AppendRecords: %v", err)
	}
	// Appending the same value again treats the 409 as the existing record.
	if out, err := p.AppendRecords(ctx, zone, []libdns.Record{a}); err != nil || len(out) != 1 {
		t.Fatalf("AppendRecords (again): %v, %d records", err, len(out))
	}
	count := func() int {
		recs, err := p.GetRecords(ctx, zone)
		if err != nil {
			t.Fatalf("GetRecords: %v", err)
		}
		n := 0
		for _, r := range recs {
			if r.RR().Name == name {
				n++
			}
		}
		return n
	}
	if n := count(); n != 2 {
		t.Fatalf("records after append = %d, want 2", n)
	}
	if _, err := p.DeleteRecords(ctx, zone, []libdns.Record{a}); err != nil {
		t.Fatalf("DeleteRecords: %v", err)
	}
	if n := count(); n != 1 {
		t.Fatalf("records after delete = %d, want 1", n)
	}
	if _, err := p.SetRecords(ctx, zone, []libdns.Record{libdns.TXT{Name: name, Text: "libdns-muumuu live test c"}}); err != nil {
		t.Fatalf("SetRecords: %v", err)
	}
	if n := count(); n != 1 {
		t.Fatalf("records after set = %d, want 1", n)
	}
}
