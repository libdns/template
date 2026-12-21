package netsite

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/libdns/libdns"
)

const zone = "example.dk."

func newTestProvider(t *testing.T, records ...apiRecord) (*Provider, *fakeAPI) {
	t.Helper()
	f, srv := newFakeAPI(t, "nsk_secret")
	f.addZone("example.dk", records...)
	return &Provider{APIToken: "nsk_secret", BaseURL: srv.URL}, f
}

// zoneContent returns the fake zone as sorted "host type value ttl" lines.
func zoneContent(f *fakeAPI) []string {
	var lines []string
	for _, r := range f.zones["example.dk"].records {
		v := r.Value
		if r.Priority != nil {
			v = strconv.Itoa(*r.Priority) + " " + v
		}
		lines = append(lines, r.Host+" "+r.Type+" "+v+" "+strconv.Itoa(r.TTLSeconds))
	}
	slices.Sort(lines)
	return lines
}

func assertZone(t *testing.T, f *fakeAPI, want ...string) {
	t.Helper()
	got := zoneContent(f)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("zone content:\n got  %q\n want %q", got, want)
	}
}

func TestACMEChallengeFlow(t *testing.T) {
	// What Caddy does for a DNS-01 challenge: append a TXT record, then
	// delete it again. Two challenges for the same name run side by side.
	p, f := newTestProvider(t)
	ctx := context.Background()

	first := libdns.TXT{Name: "_acme-challenge", Text: "token-1", TTL: time.Minute}
	second := libdns.TXT{Name: "_acme-challenge", Text: "token-2", TTL: time.Minute}

	for _, rec := range []libdns.TXT{first, second} {
		added, err := p.AppendRecords(ctx, zone, []libdns.Record{rec})
		if err != nil {
			t.Fatalf("AppendRecords: %v", err)
		}
		if txt, ok := added[0].(libdns.TXT); len(added) != 1 || !ok || txt.Text != rec.Text {
			t.Fatalf("unexpected added records: %#v", added)
		}
	}
	assertZone(t, f, "_acme-challenge TXT token-1 60", "_acme-challenge TXT token-2 60")

	// Deleting the first changes the ids of the record set; the second
	// delete must still work, because the provider reads ids fresh.
	for _, rec := range []libdns.TXT{first, second} {
		deleted, err := p.DeleteRecords(ctx, zone, []libdns.Record{rec})
		if err != nil {
			t.Fatalf("DeleteRecords: %v", err)
		}
		if len(deleted) != 1 {
			t.Fatalf("expected 1 deleted record, got %d", len(deleted))
		}
	}
	assertZone(t, f)
}

func TestGetRecordsReturnsTypedRecords(t *testing.T) {
	prio := 10
	p, _ := newTestProvider(t,
		apiRecord{Host: "@", Type: "A", Value: "192.0.2.1", TTLSeconds: 3600},
		apiRecord{Host: "www", Type: "CNAME", Value: "example.dk", TTLSeconds: 3600},
		apiRecord{Host: "@", Type: "MX", Value: "mail.example.dk", Priority: &prio, TTLSeconds: 3600},
		apiRecord{Host: "old", Type: "URL", Value: "https://example.dk/", TTLSeconds: 3600},
	)

	recs, err := p.GetRecords(context.Background(), zone)
	if err != nil {
		t.Fatalf("GetRecords: %v", err)
	}
	if len(recs) != 4 {
		t.Fatalf("expected 4 records, got %d", len(recs))
	}
	if a, ok := recs[0].(libdns.Address); !ok || a.IP != netip.MustParseAddr("192.0.2.1") {
		t.Errorf("record 0: got %#v", recs[0])
	}
	if c, ok := recs[1].(libdns.CNAME); !ok || c.Target != "example.dk." {
		t.Errorf("record 1: got %#v", recs[1])
	}
	if mx, ok := recs[2].(libdns.MX); !ok || mx.Preference != 10 || mx.Target != "mail.example.dk." {
		t.Errorf("record 2: got %#v", recs[2])
	}
	if rr, ok := recs[3].(libdns.RR); !ok || rr.Type != "URL" {
		t.Errorf("record 3: got %#v", recs[3])
	}
}

func TestAppendExistingRecordIsNotAnError(t *testing.T) {
	p, f := newTestProvider(t, apiRecord{Host: "www", Type: "A", Value: "192.0.2.1", TTLSeconds: 300})

	added, err := p.AppendRecords(context.Background(), zone, []libdns.Record{
		libdns.Address{Name: "www", IP: netip.MustParseAddr("192.0.2.1"), TTL: 5 * time.Minute},
	})
	if err != nil {
		t.Fatalf("AppendRecords: %v", err)
	}
	if len(added) != 1 {
		t.Fatalf("expected the existing record to be returned, got %d", len(added))
	}
	assertZone(t, f, "www A 192.0.2.1 300")
}

func TestSetRecordsReplacesOnlyTheRRset(t *testing.T) {
	p, f := newTestProvider(t,
		apiRecord{Host: "@", Type: "A", Value: "192.0.2.1", TTLSeconds: 3600},
		apiRecord{Host: "@", Type: "A", Value: "192.0.2.2", TTLSeconds: 3600},
		apiRecord{Host: "@", Type: "TXT", Value: "hello world", TTLSeconds: 3600},
	)

	set, err := p.SetRecords(context.Background(), zone, []libdns.Record{
		libdns.Address{Name: "@", IP: netip.MustParseAddr("192.0.2.2"), TTL: time.Hour},
		libdns.Address{Name: "@", IP: netip.MustParseAddr("192.0.2.3"), TTL: time.Hour},
	})
	if err != nil {
		t.Fatalf("SetRecords: %v", err)
	}
	if len(set) != 2 {
		t.Fatalf("expected 2 records returned, got %d", len(set))
	}
	assertZone(t, f, "@ A 192.0.2.2 3600", "@ A 192.0.2.3 3600", "@ TXT hello world 3600")
	if f.batches != 1 {
		t.Errorf("expected 1 batch request, got %d", f.batches)
	}
}

// TestZoneChangedIsReported checks that a change made by someone else between
// our read and our write is reported to the caller, and that nothing is written.
func TestZoneChangedIsReported(t *testing.T) {
	www := func(ip string) []libdns.Record {
		return []libdns.Record{libdns.Address{Name: "www", IP: netip.MustParseAddr(ip), TTL: 5 * time.Minute}}
	}
	tests := []struct {
		name  string
		write func(p *Provider) ([]libdns.Record, error)
	}{
		{"SetRecords", func(p *Provider) ([]libdns.Record, error) {
			return p.SetRecords(context.Background(), zone, www("192.0.2.9"))
		}},
		{"DeleteRecords", func(p *Provider) ([]libdns.Record, error) {
			return p.DeleteRecords(context.Background(), zone, www("192.0.2.1"))
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, f := newTestProvider(t, apiRecord{Host: "www", Type: "A", Value: "192.0.2.1", TTLSeconds: 300})
			f.beforeBatch = func(z *fakeZone) { z.serial++ }

			recs, err := tt.write(p)

			var apiErr *Error
			if !errors.As(err, &apiErr) || apiErr.Code != "DNS_ZONE_CHANGED" {
				t.Fatalf("expected DNS_ZONE_CHANGED, got %v", err)
			}
			if len(recs) != 0 {
				t.Errorf("expected no records, got %v", recs)
			}
			assertZone(t, f, "www A 192.0.2.1 300")
		})
	}
}

func TestDeleteRecordsWildcards(t *testing.T) {
	p, f := newTestProvider(t,
		apiRecord{Host: "_acme-challenge", Type: "TXT", Value: "a", TTLSeconds: 60},
		apiRecord{Host: "_acme-challenge", Type: "TXT", Value: "b", TTLSeconds: 60},
		apiRecord{Host: "www", Type: "TXT", Value: "c", TTLSeconds: 60},
	)

	// Only Name and Type set: deletes all TXT records on that name, in one
	// batch, even though each delete changes the ids of the others.
	deleted, err := p.DeleteRecords(context.Background(), zone, []libdns.Record{
		libdns.RR{Name: "_acme-challenge", Type: "TXT"},
	})
	if err != nil {
		t.Fatalf("DeleteRecords: %v", err)
	}
	if len(deleted) != 2 {
		t.Fatalf("expected 2 deleted, got %d", len(deleted))
	}
	assertZone(t, f, "www TXT c 60")
}

func TestDeleteRecordsMatchesGenericInput(t *testing.T) {
	prio := 10
	p, f := newTestProvider(t,
		apiRecord{Host: "@", Type: "MX", Value: "mail.example.dk", Priority: &prio, TTLSeconds: 3600},
	)
	// The same MX given as a generic RR, with different case and TTL unset.
	deleted, err := p.DeleteRecords(context.Background(), zone, []libdns.Record{
		libdns.RR{Name: "@", Type: "MX", Data: "10 Mail.Example.dk."},
	})
	if err != nil || len(deleted) != 1 {
		t.Fatalf("DeleteRecords: %d deleted, err %v", len(deleted), err)
	}
	assertZone(t, f)
}

func TestDeleteNothingMakesNoWrite(t *testing.T) {
	p, f := newTestProvider(t)
	deleted, err := p.DeleteRecords(context.Background(), zone, []libdns.Record{
		libdns.TXT{Name: "_acme-challenge", Text: "gone"},
	})
	if err != nil || len(deleted) != 0 || f.batches != 0 {
		t.Fatalf("deleted %d, batches %d, err %v", len(deleted), f.batches, err)
	}
}

func TestRateLimitIsRetried(t *testing.T) {
	p, f := newTestProvider(t)
	f.rateLimitNext = true
	if _, err := p.GetRecords(context.Background(), zone); err != nil {
		t.Fatalf("GetRecords after 429: %v", err)
	}
}

func TestListZones(t *testing.T) {
	p, _ := newTestProvider(t)
	zones, err := p.ListZones(context.Background())
	if err != nil {
		t.Fatalf("ListZones: %v", err)
	}
	if len(zones) != 1 || zones[0].Name != "example.dk." {
		t.Fatalf("unexpected zones: %+v", zones)
	}
}

func TestMissingToken(t *testing.T) {
	p := &Provider{}
	if _, err := p.GetRecords(context.Background(), zone); err == nil {
		t.Fatal("expected error without APIToken")
	}
}

func TestAPIErrorIsReported(t *testing.T) {
	_, srv := newFakeAPI(t, "nsk_secret")
	p := &Provider{APIToken: "nsk_wrong", BaseURL: srv.URL}
	_, err := p.GetRecords(context.Background(), zone)
	var apiErr *Error
	if !errors.As(err, &apiErr) || apiErr.Code != "INVALID_API_KEY" || apiErr.HTTPStatus != 401 {
		t.Fatalf("expected INVALID_API_KEY error, got %v", err)
	}
}

func TestUserAgent(t *testing.T) {
	p, f := newTestProvider(t)
	ctx := context.Background()

	if _, err := p.GetRecords(ctx, zone); err != nil {
		t.Fatalf("GetRecords: %v", err)
	}
	if want := "libdns-netsite (+https://github.com/libdns/netsite)"; f.userAgent != want {
		t.Errorf("default User-Agent: got %q, want %q", f.userAgent, want)
	}

	p.UserAgent = "caddy/2.9.1"
	if _, err := p.GetRecords(ctx, zone); err != nil {
		t.Fatalf("GetRecords: %v", err)
	}
	if f.userAgent != "caddy/2.9.1" {
		t.Errorf("overridden User-Agent: got %q, want %q", f.userAgent, "caddy/2.9.1")
	}
}

func TestEmptyNameIsRefused(t *testing.T) {
	p, f := newTestProvider(t,
		apiRecord{Host: "@", Type: "A", Value: "192.0.2.1", TTLSeconds: 3600},
		apiRecord{Host: "@", Type: "TXT", Value: "keep me", TTLSeconds: 3600},
	)
	ctx := context.Background()

	// A zero-valued record must not be read as "everything at the apex".
	if _, err := p.DeleteRecords(ctx, zone, []libdns.Record{libdns.RR{}}); err == nil {
		t.Error("DeleteRecords with empty name: expected error")
	}
	if _, err := p.AppendRecords(ctx, zone, []libdns.Record{libdns.TXT{Text: "x"}}); err == nil {
		t.Error("AppendRecords with empty name: expected error")
	}
	if _, err := p.SetRecords(ctx, zone, []libdns.Record{libdns.TXT{Text: "x"}}); err == nil {
		t.Error("SetRecords with empty name: expected error")
	}
	if f.batches != 0 {
		t.Errorf("expected no batch requests, got %d", f.batches)
	}
	assertZone(t, f, "@ A 192.0.2.1 3600", "@ TXT keep me 3600")
}

func TestEmptyInputMakesNoWrite(t *testing.T) {
	p, f := newTestProvider(t)
	ctx := context.Background()
	for name, call := range map[string]func(context.Context, string, []libdns.Record) ([]libdns.Record, error){
		"AppendRecords": p.AppendRecords,
		"SetRecords":    p.SetRecords,
		"DeleteRecords": p.DeleteRecords,
	} {
		if recs, err := call(ctx, zone, nil); err != nil || len(recs) != 0 {
			t.Errorf("%s(nil): got %d records, err %v", name, len(recs), err)
		}
	}
	if f.batches != 0 {
		t.Errorf("expected no batch requests, got %d", f.batches)
	}
}

func TestBatchErrorKeepsAPIError(t *testing.T) {
	// Every operation fails: the API answers an error that carries the rows.
	p, f := newTestProvider(t, apiRecord{Host: "www", Type: "A", Value: "192.0.2.1", TTLSeconds: 300})

	added, err := p.AppendRecords(context.Background(), zone, []libdns.Record{
		libdns.CNAME{Name: "www", Target: "example.dk."},
	})
	if len(added) != 0 {
		t.Errorf("expected nothing added, got %d", len(added))
	}
	var apiErr *Error
	if !errors.As(err, &apiErr) {
		t.Fatalf("expected an *Error in the chain, got %v", err)
	}
	if apiErr.Code != "DNS_RECORD_CONFLICT" || apiErr.HTTPStatus != 409 || apiErr.RequestID != "req_fake" {
		t.Errorf("unexpected API error: %+v", apiErr)
	}
	if !strings.Contains(err.Error(), `create CNAME www "example.dk"`) {
		t.Errorf("error does not name the failed operation: %v", err)
	}
	assertZone(t, f, "www A 192.0.2.1 300")
}

func TestPartialBatch(t *testing.T) {
	// One operation fails, one applies: HTTP 207. The applied record is
	// returned together with an error about the failed one.
	p, f := newTestProvider(t, apiRecord{Host: "www", Type: "A", Value: "192.0.2.1", TTLSeconds: 300})

	added, err := p.AppendRecords(context.Background(), zone, []libdns.Record{
		libdns.CNAME{Name: "www", Target: "example.dk."},
		libdns.TXT{Name: "www", Text: "ok", TTL: 5 * time.Minute},
	})
	if err == nil || !strings.Contains(err.Error(), "1 of 2 operations did not succeed") {
		t.Fatalf("expected an error about 1 of 2 operations, got %v", err)
	}
	if len(added) != 1 {
		t.Fatalf("expected 1 added record, got %d", len(added))
	}
	if txt, ok := added[0].(libdns.TXT); !ok || txt.Text != "ok" {
		t.Errorf("unexpected added record: %#v", added[0])
	}
	assertZone(t, f, "www A 192.0.2.1 300", "www TXT ok 300")
}

func TestSetRecordsWithoutSerial(t *testing.T) {
	// A zone without a readable SOA has no serial: the batch is then sent
	// without expected_serial.
	p, f := newTestProvider(t, apiRecord{Host: "www", Type: "A", Value: "192.0.2.1", TTLSeconds: 300})
	f.zones["example.dk"].noSerial = true

	if _, err := p.SetRecords(context.Background(), zone, []libdns.Record{
		libdns.Address{Name: "www", IP: netip.MustParseAddr("192.0.2.2"), TTL: 5 * time.Minute},
	}); err != nil {
		t.Fatalf("SetRecords: %v", err)
	}
	if f.zones["example.dk"].sentSerial {
		t.Error("expected no expected_serial in the batch")
	}
	assertZone(t, f, "www A 192.0.2.2 300")
}
