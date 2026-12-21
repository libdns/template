// Package main holds integration tests that run against the real Netsite API.
// It is a separate module so that the root module does not depend on the
// libdns test suite.
//
// Configuration, from the environment (see .env.example):
//
//	NETSITE_API_TOKEN   API key (nsk_...). Required, or every test is skipped.
//	NETSITE_TEST_ZONE   Zone to test in, with trailing dot (example.dk.). Required.
//	NETSITE_FULL_SUITE  Set to 1 to also run the official libdns test suite.
//	                    It needs a key with the Manage permission, and creates
//	                    and deletes records named test-* of many types.
//
// The tests only create and delete records they made themselves.
package main

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/libdns/libdns"
	"github.com/libdns/libdns/libdnstest"
	"github.com/libdns/netsite"
)

// setup returns a provider and zone from the environment, or skips the test.
func setup(t *testing.T) (*netsite.Provider, string) {
	t.Helper()
	token := os.Getenv("NETSITE_API_TOKEN")
	zone := os.Getenv("NETSITE_TEST_ZONE")
	if token == "" || zone == "" {
		t.Skip("set NETSITE_API_TOKEN and NETSITE_TEST_ZONE to run integration tests")
	}
	if !strings.HasSuffix(zone, ".") {
		t.Fatal("NETSITE_TEST_ZONE must end with a dot, e.g. example.dk.")
	}
	return &netsite.Provider{APIToken: token}, zone
}

// TestACMEChallenge does what Caddy does for DNS-01: create the challenge
// TXT record and delete it again. It runs two challenges on the same name at
// once, as happens when a certificate covers both example.dk and
// *.example.dk. Works with a "Certificate renewal" key.
func TestACMEChallenge(t *testing.T) {
	p, zone := setup(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	name := "_acme-challenge.libdns-test"
	first := libdns.TXT{Name: name, Text: "libdns-test-1-" + time.Now().Format("150405"), TTL: time.Minute}
	second := libdns.TXT{Name: name, Text: "libdns-test-2-" + time.Now().Format("150405"), TTL: time.Minute}

	// Clean up whatever is left at the name, also if the test fails halfway.
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if _, err := p.DeleteRecords(ctx, zone, []libdns.Record{libdns.RR{Name: name, Type: "TXT"}}); err != nil {
			t.Logf("cleanup: %v", err)
		}
	})

	for _, rec := range []libdns.TXT{first, second} {
		added, err := p.AppendRecords(ctx, zone, []libdns.Record{rec})
		if err != nil {
			t.Fatalf("AppendRecords(%q): %v", rec.Text, err)
		}
		if len(added) != 1 {
			t.Fatalf("AppendRecords(%q): returned %d records", rec.Text, len(added))
		}
	}
	assertTXT(t, ctx, p, zone, name, first.Text, second.Text)

	deleted, err := p.DeleteRecords(ctx, zone, []libdns.Record{first})
	if err != nil {
		t.Fatalf("DeleteRecords(first): %v", err)
	}
	if len(deleted) != 1 {
		t.Fatalf("DeleteRecords(first): deleted %d records, want 1", len(deleted))
	}
	assertTXT(t, ctx, p, zone, name, second.Text)

	// The second record's id changed when the first was deleted; this
	// checks that the provider looks it up again.
	if deleted, err := p.DeleteRecords(ctx, zone, []libdns.Record{second}); err != nil || len(deleted) != 1 {
		t.Fatalf("DeleteRecords(second): deleted %d, err %v", len(deleted), err)
	}
	assertTXT(t, ctx, p, zone, name)

	// Both values in one call each. The delete sends two deletes from the
	// same record set in one batch: each delete gives the other records of
	// the set new ids, so this checks that Netsite resolves the ids of a
	// batch against the zone as it was before the batch.
	added, err := p.AppendRecords(ctx, zone, []libdns.Record{first, second})
	if err != nil {
		t.Fatalf("AppendRecords(both): %v", err)
	}
	if len(added) != 2 {
		t.Fatalf("AppendRecords(both): returned %d records, want 2", len(added))
	}
	assertTXT(t, ctx, p, zone, name, first.Text, second.Text)

	deleted, err = p.DeleteRecords(ctx, zone, []libdns.Record{first, second})
	if err != nil {
		t.Fatalf("DeleteRecords(both): %v", err)
	}
	if len(deleted) != 2 {
		t.Fatalf("DeleteRecords(both): deleted %d records, want 2", len(deleted))
	}
	assertTXT(t, ctx, p, zone, name)
}

// assertTXT checks that the TXT values at name are exactly want.
func assertTXT(t *testing.T, ctx context.Context, p *netsite.Provider, zone, name string, want ...string) {
	t.Helper()
	recs, err := p.GetRecords(ctx, zone)
	if err != nil {
		t.Fatalf("GetRecords: %v", err)
	}
	var got []string
	for _, r := range recs {
		if txt, ok := r.(libdns.TXT); ok && txt.Name == name {
			got = append(got, txt.Text)
		}
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("TXT values at %s: got %q, want %q", name, got, want)
	}
}

// TestLibdnsSuite runs the official libdns provider test suite.
func TestLibdnsSuite(t *testing.T) {
	p, zone := setup(t)
	if os.Getenv("NETSITE_FULL_SUITE") != "1" {
		t.Skip("set NETSITE_FULL_SUITE=1 to run the libdns test suite (needs a Manage key)")
	}
	suite := libdnstest.NewTestSuite(p, zone)
	suite.Timeout = 2 * time.Minute
	// Netsite does not support these record types.
	suite.SkipRRTypes = map[string]bool{"SVCB": true, "HTTPS": true}
	suite.RunTests(t)
}
