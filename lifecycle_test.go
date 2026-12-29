package openprovider

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/libdns/libdns"
	"github.com/libdns/openprovider/client"
)

func lifecycleRecords(name string, updated bool) []libdns.Record {
	const ttl = 10 * time.Minute
	v4, v6, text, priority := "192.0.2.10", "2001:db8::10", "initial", uint16(10)
	if updated {
		v4, v6, text, priority = "192.0.2.20", "2001:db8::20", "updated", 20
	}
	return []libdns.Record{
		libdns.Address{Name: name, TTL: ttl, IP: netip.MustParseAddr(v4)},
		libdns.Address{Name: name, TTL: ttl, IP: netip.MustParseAddr(v6)},
		libdns.MX{Name: name, TTL: ttl, Preference: priority, Target: "ns1.openprovider.eu."},
		libdns.TXT{Name: name, TTL: ttl, Text: text},
		libdns.TXT{Name: name, TTL: ttl, Text: "unchanged"},
	}
}

// exerciseRecordLifecycle runs the same assertions against local TLS and live DNS APIs.
func exerciseRecordLifecycle(t *testing.T, p *Provider, zone, prefix string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
	defer cancel()
	zones, err := p.ListZones(ctx)
	if err != nil {
		t.Fatalf("ListZones: %v", err)
	}
	if !slices.ContainsFunc(zones, func(z libdns.Zone) bool {
		return strings.EqualFold(strings.TrimSuffix(z.Name, "."), strings.TrimSuffix(zone, "."))
	}) {
		t.Fatal("test zone missing from ListZones")
	}
	named, wild := "host."+prefix, "*."+prefix
	before, stars := lifecycleRecords(named, false), lifecycleRecords(wild, false)
	after, newStars := lifecycleRecords(named, true), lifecycleRecords(wild, true)
	both := slices.Concat(before, stars)

	checkZone := func(stage string, want []libdns.Record) {
		t.Helper()
		all, err := p.GetRecords(ctx, zone)
		if err != nil {
			t.Fatalf("GetRecords %s: %v", stage, err)
		}
		var got []libdns.Record
		for _, r := range all {
			name := r.RR().Name
			if strings.EqualFold(name, named) || strings.EqualFold(name, wild) {
				got = append(got, r)
			}
		}
		checkLifecycleRecords(t, stage, got, want)
	}
	checkZone("before append", nil)

	// Register recovery before the first write in case its response is lost.
	complete := false
	t.Cleanup(func() {
		if complete {
			return
		}
		cleanup, stop := context.WithTimeout(context.Background(), 45*time.Second)
		defer stop()
		var filters []libdns.Record
		for _, r := range both {
			rr := r.RR()
			filters = append(filters, libdns.RR{Name: rr.Name, Type: rr.Type})
		}
		if _, err := p.DeleteRecords(cleanup, zone, filters); err != nil {
			t.Errorf("cleanup under %s: %v", prefix, err)
		}
	})

	type operation func(context.Context, string, []libdns.Record) ([]libdns.Record, error)
	for _, step := range []struct {
		label           string
		run             operation
		input, wantZone []libdns.Record
	}{
		{"append both", p.AppendRecords, both, both},
		{"set named", p.SetRecords, after, slices.Concat(after, stars)},
		{"set wildcard", p.SetRecords, newStars, slices.Concat(after, newStars)},
		{"delete named", p.DeleteRecords, after, newStars},
		{"delete wildcard", p.DeleteRecords, newStars, nil},
	} {
		got, err := step.run(ctx, zone, step.input)
		if err != nil {
			t.Fatalf("%s: %v", step.label, err)
		}
		checkLifecycleRecords(t, step.label+" result", got, step.input)
		checkZone("after "+step.label, step.wantZone)
	}
	complete = true
}

func checkLifecycleRecords(t *testing.T, stage string, got, want []libdns.Record) {
	t.Helper()
	// Compare parsed record values without relying on API ordering or provider metadata.
	key := func(r libdns.Record) libdns.RR {
		rr := r.RR()
		if rr.Type == "MX" {
			rr.Data = strings.TrimSuffix(rr.Data, ".")
		}
		return rr
	}
	counts := make(map[libdns.RR]int)
	for _, r := range got {
		switch r.(type) {
		case libdns.Address, libdns.MX, libdns.TXT:
			counts[key(r)]++
		default:
			t.Fatalf("%s: unexpected record type %T", stage, r)
		}
	}
	for _, r := range want {
		counts[key(r)]--
	}
	for rr, n := range counts {
		if n != 0 {
			t.Errorf("%s: %s %s TTL %v data %q count difference %+d", stage, rr.Name, rr.Type, rr.TTL, rr.Data, n)
		}
	}
	if t.Failed() {
		t.FailNow()
	}
}

func TestRecordLifecycle(t *testing.T) {
	exerciseRecordLifecycle(t, lifecycleProvider(t), "example.com.", "matrix")
}

func lifecycleProvider(t *testing.T) *Provider {
	t.Helper()
	// Store relative wire records and return fully qualified names on reads.
	var mu sync.Mutex
	var records []client.APIRecord
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.Method + " " + r.URL.Path {
		case "GET /dns/zones":
			io.WriteString(w, `{"data":{"total":1,"results":[{"name":"example.com"}]}}`)
		case "GET /dns/zones/example.com":
			full := slices.Clone(records)
			for i := range full {
				full[i].Name += ".example.com"
			}
			if err := json.NewEncoder(w).Encode(map[string]any{"data": client.Zone{Name: "example.com", Records: full}}); err != nil {
				t.Error(err)
			}
		case "PUT /dns/zones/example.com":
			var body struct {
				Records client.RecordUpdates `json:"records"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
				w.WriteHeader(400)
				return
			}
			changes := body.Records
			for _, old := range changes.Remove {
				i := slices.Index(records, old)
				if i < 0 {
					t.Errorf("unknown removal %+v", old)
					continue
				}
				records = slices.Delete(records, i, i+1)
			}
			for _, change := range changes.Update {
				i := slices.Index(records, change.OriginalRecord)
				if i < 0 {
					t.Errorf("unknown original %+v", change.OriginalRecord)
					continue
				}
				records[i] = change.Record
			}
			records = append(records, changes.Add...)
			// Simulate an API that stores MX targets without the final dot.
			for i := range records {
				if records[i].Type == "MX" && records[i].Value != "." {
					records[i].Value = strings.TrimSuffix(records[i].Value, ".")
				}
			}
			io.WriteString(w, `{"data":{}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	return providerWithClientToken("test", server)
}

func TestMultipleTXTValues(t *testing.T) {
	const zone = "example.com."
	for _, name := range []string{"_acme-challenge", "*.test"} {
		t.Run(name, func(t *testing.T) {
			p := lifecycleProvider(t)
			first := libdns.TXT{Name: name, TTL: 10 * time.Minute, Text: "Challenge"}
			second := first
			second.Text = "challenge"
			for _, r := range []libdns.Record{first, second} {
				if _, err := p.AppendRecords(t.Context(), zone, []libdns.Record{r}); err != nil {
					t.Fatal(err)
				}
			}
			check := func(want ...libdns.Record) {
				t.Helper()
				got, err := p.GetRecords(t.Context(), zone)
				if err != nil {
					t.Fatal(err)
				}
				checkLifecycleRecords(t, "TXT values", got, want)
			}
			check(first, second)
			if _, err := p.SetRecords(t.Context(), zone, []libdns.Record{second, first}); err != nil {
				t.Fatal(err)
			}
			check(first, second)
			removed, err := p.DeleteRecords(t.Context(), zone, []libdns.Record{second})
			if err != nil {
				t.Fatal(err)
			}
			checkLifecycleRecords(t, "selective deletion", removed, []libdns.Record{second})
			check(first)
			if _, err := p.DeleteRecords(t.Context(), zone, []libdns.Record{libdns.TXT{Name: name}}); err != nil {
				t.Fatal(err)
			}
			check()
		})
	}
}
