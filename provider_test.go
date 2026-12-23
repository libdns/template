package arabyhost

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"

	domainreseller "github.com/arabyhost/domain-reseller-go"
	"github.com/libdns/libdns"
)

const zone = "example.com."

// zoneFile stands in for the API and keeps one zone the way it does: one change at a time, no record twice.
type zoneFile struct {
	sync.Mutex
	active  bool
	forward *domainreseller.Forward
	records []domainreseller.Record
	last    int
}

func (z *zoneFile) RoundTrip(r *http.Request) (*http.Response, error) {
	z.Lock()
	defer z.Unlock()
	path := strings.TrimPrefix(r.URL.Path, "/api/partner/v1/domains")
	reply := func(status int, data any) (*http.Response, error) {
		key := "data"
		if status >= 400 {
			key, data = "error", map[string]any{"code": data, "message": data}
		}
		text, err := json.Marshal(map[string]any{key: data, "meta": map[string]int{"last_page": 1}})

		return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(string(text)))}, err
	}
	switch {
	case path == "":
		return reply(200, []map[string]any{
			{"domain": "example.com", "status": "active", "dns": map[string]any{"records": z.records}},
			{"domain": "elsewhere.com", "status": "active", "dns": nil},
		})
	case !strings.HasPrefix(path, "/example.com/dns"):
		return reply(404, "domain_not_found")
	case r.Method != http.MethodGet && !z.active && r.Method != http.MethodPut:
		return reply(409, "dns_not_active")
	case r.Method == http.MethodPost:
		var record domainreseller.Record
		if err := json.NewDecoder(r.Body).Decode(&record); err != nil {
			return nil, err
		}

		return reply(201, map[string]any{"record": z.add(record)})
	case r.Method == http.MethodDelete:
		id := path[strings.LastIndex(path, "/")+1:]
		for i, record := range z.records {
			if record.ID == id {
				z.records = append(z.records[:i:i], z.records[i+1:]...)

				return reply(200, map[string]any{"removed": id})
			}
		}

		return reply(404, "record_not_found")
	case r.Method == http.MethodPut:
		var set domainreseller.DNS
		if err := json.NewDecoder(r.Body).Decode(&set); err != nil {
			return nil, err
		}
		z.active, z.records, z.forward = true, nil, set.Forward
		for _, record := range set.Records {
			z.add(record)
		}
	}

	return reply(200, map[string]any{"domain": "example.com", "active": z.active, "records": z.records, "forward": z.forward})
}

func (z *zoneFile) add(record domainreseller.Record) domainreseller.Record {
	for _, kept := range z.records {
		if set(kept) == set(record) && kept.Value == record.Value && preference(kept) == preference(record) {
			return kept
		}
	}
	z.last++
	record.ID = fmt.Sprintf("%026d", z.last)
	z.records = append(z.records, record)

	return record
}

func provider(active bool, records ...domainreseller.Record) (*Provider, *zoneFile) {
	file := &zoneFile{active: active, forward: &domainreseller.Forward{URL: "https://example.net"}}
	for _, record := range records {
		file.add(record)
	}

	return &Provider{
		APIKey:  "ahdp_test",
		options: []domainreseller.Option{domainreseller.WithHTTPClient(&http.Client{Transport: file})},
	}, file
}

func start() []domainreseller.Record {
	ten := 10

	return []domainreseller.Record{
		{Type: "A", Host: "@", Value: "192.0.2.1"},
		{Type: "A", Host: "@", Value: "192.0.2.2"},
		{Type: "MX", Host: "@", Value: "mail.example.com", Priority: &ten},
		{Type: "TXT", Host: "@", Value: "v=spf1 mx ~all"},
		{Type: "CNAME", Host: "www", Value: "example.com"},
	}
}

func lines(t *testing.T, records []libdns.Record, err error) string {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	rows := make([]string, 0, len(records))
	for _, record := range records {
		if _, opaque := record.(libdns.RR); opaque {
			t.Errorf("an opaque record came back: %v", record)
		}
		rr := record.RR()
		rows = append(rows, fmt.Sprintf("%s %s %s %s", rr.Name, rr.TTL, rr.Type, rr.Data))
	}
	sort.Strings(rows)

	return strings.Join(rows, "\n")
}

func same(t *testing.T, want, got string) {
	t.Helper()
	if want != got {
		t.Errorf("want:\n%s\ngot:\n%s", want, got)
	}
}

func TestGet(t *testing.T) {
	p, _ := provider(true, start()...)
	records, err := p.GetRecords(context.Background(), zone)
	same(t, `@ 5m0s A 192.0.2.1
@ 5m0s A 192.0.2.2
@ 5m0s MX 10 mail.example.com.
@ 5m0s TXT v=spf1 mx ~all
www 5m0s CNAME example.com.`, lines(t, records, err))

	zones, err := p.ListZones(context.Background())
	if err != nil || len(zones) != 1 || zones[0].Name != zone {
		t.Errorf("zones: %v, %v", zones, err)
	}
}

func TestAppendAndDelete(t *testing.T) {
	p, file := provider(true, start()...)
	ctx := context.Background()
	first := libdns.TXT{Name: "_acme-challenge", Text: "one"}
	second := libdns.RR{Name: "_acme-challenge", Type: "TXT", Data: "two"}
	added, err := p.AppendRecords(ctx, zone, []libdns.Record{first, second})
	same(t, "_acme-challenge 5m0s TXT one\n_acme-challenge 5m0s TXT two", lines(t, added, err))
	again, err := p.AppendRecords(ctx, zone, []libdns.Record{first})
	same(t, "_acme-challenge 5m0s TXT one", lines(t, again, err))
	if len(file.records) != 7 {
		t.Errorf("records: %v", file.records)
	}

	deleted, err := p.DeleteRecords(ctx, zone, []libdns.Record{first, libdns.TXT{Name: "_acme-challenge", Text: "three"}, libdns.TXT{Name: "@", Text: "other"}})
	same(t, "_acme-challenge 5m0s TXT one", lines(t, deleted, err))
	deleted, err = p.DeleteRecords(ctx, zone, []libdns.Record{libdns.RR{Name: "_acme-challenge"}, libdns.RR{Name: "@", Type: "A"}, libdns.MX{Name: "@", Preference: 20, Target: "mail.example.com."}})
	same(t, "@ 5m0s A 192.0.2.1\n@ 5m0s A 192.0.2.2\n_acme-challenge 5m0s TXT two", lines(t, deleted, err))
	deleted, err = p.DeleteRecords(ctx, zone, []libdns.Record{libdns.MX{Name: "@", Preference: 10, Target: "Mail.example.com."}, libdns.CNAME{Name: "WWW", Target: "example.com."}})
	same(t, "@ 5m0s MX 10 mail.example.com.\nwww 5m0s CNAME example.com.", lines(t, deleted, err))
}

func TestSetReplacesOnlyItsOwnSets(t *testing.T) {
	p, file := provider(true, start()...)
	set, err := p.SetRecords(context.Background(), zone, []libdns.Record{
		libdns.Address{Name: "@", IP: netip.MustParseAddr("192.0.2.3")},
		libdns.Address{Name: "@", IP: netip.MustParseAddr("2001:db8::1")},
	})
	same(t, "@ 5m0s A 192.0.2.3\n@ 5m0s AAAA 2001:db8::1", lines(t, set, err))
	left, err := p.GetRecords(context.Background(), zone)
	same(t, `@ 5m0s A 192.0.2.3
@ 5m0s AAAA 2001:db8::1
@ 5m0s MX 10 mail.example.com.
@ 5m0s TXT v=spf1 mx ~all
www 5m0s CNAME example.com.`, lines(t, left, err))
	if file.forward == nil {
		t.Error("the domain's forward was lost")
	}
}

func TestTogether(t *testing.T) {
	p, file := provider(true, start()...)
	var all sync.WaitGroup
	for i := 0; i < 10; i++ {
		all.Add(1)
		go func(i int) {
			defer all.Done()
			record := libdns.TXT{Name: fmt.Sprintf("host%d", i), Text: "x"}
			if _, err := p.SetRecords(context.Background(), zone, []libdns.Record{record}); err != nil {
				t.Error(err)
			}
		}(i)
	}
	all.Wait()
	if len(file.records) != 15 {
		t.Errorf("a change was lost: %d records", len(file.records))
	}
}

func TestRefusals(t *testing.T) {
	ctx := context.Background()
	txt := []libdns.Record{libdns.TXT{Name: "a", Text: "b"}}

	p, file := provider(false)
	if _, err := p.SetRecords(ctx, zone, txt); err == nil || file.active {
		t.Error("a domain on other nameservers was switched")
	}
	if _, err := p.AppendRecords(ctx, zone, txt); domainreseller.Code(err) != "dns_not_active" {
		t.Errorf("append on other nameservers: %v", err)
	}

	p, file = provider(true, start()...)
	records, err := p.AppendRecords(ctx, zone, append(txt, libdns.CAA{Name: "@", Tag: "issue", Value: "letsencrypt.org"}))
	if err == nil || len(records) != 0 || len(file.records) != 5 {
		t.Errorf("a type that is not served: %v, %v", records, err)
	}

	for _, method := range []func(context.Context, string, []libdns.Record) ([]libdns.Record, error){p.AppendRecords, p.SetRecords, p.DeleteRecords} {
		if _, err := method(ctx, "other.com.", txt); err == nil {
			t.Error("a domain of someone else was accepted")
		}
	}
	if _, err := (&Provider{}).GetRecords(ctx, zone); err == nil {
		t.Error("no key was accepted")
	}
}

// TestLive runs with a key and a domain of your own: ARABYHOST_DOMAIN_KEY=ahdp_... ARABYHOST_ZONE=example.com. go test
// It adds, replaces and deletes TXT records under libdns-test and leaves the others as they are.
func TestLive(t *testing.T) {
	key, zone := os.Getenv("ARABYHOST_DOMAIN_KEY"), os.Getenv("ARABYHOST_ZONE")
	if key == "" || zone == "" {
		t.Skip("ARABYHOST_DOMAIN_KEY and ARABYHOST_ZONE are not set")
	}
	p := &Provider{APIKey: key}
	ctx := context.Background()
	before, err := p.GetRecords(ctx, zone)
	untouched := lines(t, before, err)

	added, err := p.AppendRecords(ctx, zone, []libdns.Record{libdns.TXT{Name: "libdns-test", Text: "one"}, libdns.TXT{Name: "libdns-test", Text: `two "quoted"`}})
	same(t, "libdns-test 5m0s TXT one\nlibdns-test 5m0s TXT two \"quoted\"", lines(t, added, err))
	set, err := p.SetRecords(ctx, zone, []libdns.Record{libdns.TXT{Name: "libdns-test", Text: "three"}})
	same(t, "libdns-test 5m0s TXT three", lines(t, set, err))
	deleted, err := p.DeleteRecords(ctx, zone, []libdns.Record{libdns.RR{Name: "libdns-test", Type: "TXT"}})
	same(t, "libdns-test 5m0s TXT three", lines(t, deleted, err))
	after, err := p.GetRecords(ctx, zone)
	same(t, untouched, lines(t, after, err))
	zones, err := p.ListZones(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, z := range zones {
		if z.Name == strings.TrimSuffix(zone, ".")+"." {
			return
		}
	}
	t.Errorf("%s is not among the account's zones", zone)
}
