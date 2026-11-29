package noderings

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/libdns/libdns"
)

// fakeAPI mimics the parts of the NodeRings API the provider uses, including
// its quirks: the records name filter matches substrings and TTLs are strings.
type fakeAPI struct {
	t        *testing.T
	mu       sync.Mutex
	sets     map[string]recordSet // "name|TYPE"
	fail503  int                  // answer the next N requests with 503
	requests int
	orgSeen  string
}

func newFakeAPI(t *testing.T) (*fakeAPI, *Provider) {
	f := &fakeAPI{t: t, sets: map[string]recordSet{
		"@|SOA": {Name: "@", Type: "SOA", TTL: 3600, RData: []string{"ans1.nrings.io. hostmaster.nrings.io. 1 10800 3600 604800 3600"}},
		"@|NS":  {Name: "@", Type: "NS", TTL: 3600, RData: []string{"ans1.nrings.io.", "ans2.nrings.io."}},
	}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, &Provider{APIToken: "secret", BaseURL: srv.URL}
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests++
	if r.Header.Get("Authorization") != "Bearer secret" {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"code":16,"message":"invalid token"}`))
		return
	}
	f.orgSeen = r.Header.Get("X-Organization-ID")
	if f.fail503 > 0 {
		f.fail503--
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/v1/dns/zones":
		_, _ = w.Write([]byte(`{"zones":[{"id":"z1","name":"example.com","timestamps":{"createTime":"x"}},{"id":"z2","name":"sub.example.com"}],"totalCount":"2"}`))
	case r.URL.Path == "/v1/dns/zones/z1/records":
		f.records(w, r)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *fakeAPI) records(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	switch r.Method {
	case http.MethodGet:
		var keys []string
		for k, s := range f.sets {
			if n := q.Get("name"); n != "" && !strings.Contains(s.Name, n) {
				continue
			}
			if t := q.Get("type"); t != "" && s.Type != t {
				continue
			}
			keys = append(keys, k)
		}
		sort.Strings(keys)
		page, _ := strconv.Atoi(q.Get("page"))
		size, _ := strconv.Atoi(q.Get("pageSize"))
		total := len(keys)
		if lo := page * size; lo < len(keys) {
			keys = keys[lo:]
			if len(keys) > size {
				keys = keys[:size]
			}
		} else {
			keys = nil
		}
		out := []map[string]any{}
		for _, k := range keys {
			s := f.sets[k]
			out = append(out, map[string]any{"name": s.Name, "type": s.Type, "ttl": strconv.Itoa(s.TTL), "rdata": s.RData, "system": false})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"records": out, "totalCount": total})
	case http.MethodPut:
		var body struct {
			Record struct {
				Name  string   `json:"name"`
				Type  string   `json:"type"`
				TTL   int      `json:"ttl"`
				RData []string `json:"rdata"`
			} `json:"record"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		seen := map[string]bool{}
		for _, d := range body.Record.RData {
			if seen[d] {
				w.WriteHeader(http.StatusUnprocessableEntity)
				return
			}
			seen[d] = true
		}
		rec := body.Record
		if rec.TTL < 30 || rec.TTL > 86400 {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"code":3,"message":"TTL must be between 30 and 86400 seconds"}`))
			return
		}
		f.sets[rec.Name+"|"+rec.Type] = recordSet{Name: rec.Name, Type: rec.Type, TTL: rec.TTL, RData: rec.RData}
		_, _ = w.Write([]byte(`{}`))
	case http.MethodDelete:
		k := q.Get("name") + "|" + q.Get("type")
		if _, ok := f.sets[k]; !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		delete(f.sets, k)
		_, _ = w.Write([]byte(`{}`))
	}
}

func (f *fakeAPI) set(name, typ string) (recordSet, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.sets[name+"|"+typ]
	return s, ok
}

func TestAppendConcurrentTXTValuesBothLand(t *testing.T) {
	f, p := newFakeAPI(t)
	ctx := context.Background()
	var wg sync.WaitGroup
	for _, v := range []string{"token-one", "token-two"} {
		wg.Add(1)
		go func(v string) {
			defer wg.Done()
			if _, err := p.AppendRecords(ctx, "example.com.", []libdns.Record{libdns.TXT{Name: "_acme-challenge", TTL: 60 * time.Second, Text: v}}); err != nil {
				t.Error(err)
			}
		}(v)
	}
	wg.Wait()
	s, ok := f.set("_acme-challenge", "TXT")
	if !ok || len(s.RData) != 2 {
		t.Fatalf("want 2 TXT values, got %+v", s)
	}
	if s.TTL != 60 {
		t.Fatalf("want TTL 60, got %d", s.TTL)
	}

	// Appending an existing value changes nothing and returns nothing.
	added, err := p.AppendRecords(ctx, "example.com", []libdns.Record{libdns.TXT{Name: "_acme-challenge", Text: "token-one"}})
	if err != nil || len(added) != 0 {
		t.Fatalf("re-append: added=%v err=%v", added, err)
	}
}

func TestDeleteRemovesOnlyMatchingValueAndExactName(t *testing.T) {
	f, p := newFakeAPI(t)
	ctx := context.Background()
	recs := []libdns.Record{
		libdns.TXT{Name: "_acme-challenge", Text: "a"},
		libdns.TXT{Name: "_acme-challenge", Text: "b"},
		libdns.TXT{Name: "_acme-challenge.www", Text: "a"},
	}
	if _, err := p.AppendRecords(ctx, "example.com.", recs); err != nil {
		t.Fatal(err)
	}

	deleted, err := p.DeleteRecords(ctx, "example.com.", []libdns.Record{libdns.TXT{Name: "_acme-challenge", Text: "a"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(deleted) != 1 {
		t.Fatalf("want 1 deleted, got %v", deleted)
	}
	if s, _ := f.set("_acme-challenge", "TXT"); len(s.RData) != 1 || unquoteTXT(s.RData[0]) != "b" {
		t.Fatalf("want only b left, got %+v", s)
	}
	if s, ok := f.set("_acme-challenge.www", "TXT"); !ok || len(s.RData) != 1 {
		t.Fatalf("the www record must be untouched, got %+v", s)
	}

	// Deleting the last value removes the set; deleting again is a no-op.
	for i := 0; i < 2; i++ {
		if _, err := p.DeleteRecords(ctx, "example.com.", []libdns.Record{libdns.TXT{Name: "_acme-challenge", Text: "b"}}); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok := f.set("_acme-challenge", "TXT"); ok {
		t.Fatal("empty set must be deleted")
	}
}

func TestDeleteByNameOnly(t *testing.T) {
	f, p := newFakeAPI(t)
	ctx := context.Background()
	_, err := p.SetRecords(ctx, "example.com.", []libdns.Record{
		libdns.TXT{Name: "old", Text: "x"},
		libdns.Address{Name: "old", IP: mustAddr(t, "192.0.2.1")},
	})
	if err != nil {
		t.Fatal(err)
	}
	deleted, err := p.DeleteRecords(ctx, "example.com.", []libdns.Record{libdns.RR{Name: "old"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(deleted) != 2 {
		t.Fatalf("want 2 deleted, got %v", deleted)
	}
	if _, ok := f.set("old", "A"); ok {
		t.Fatal("A must be gone")
	}
}

func TestSetRecordsReplacesSet(t *testing.T) {
	f, p := newFakeAPI(t)
	ctx := context.Background()
	for _, ips := range [][]string{{"192.0.2.1", "192.0.2.2"}, {"192.0.2.3"}} {
		var recs []libdns.Record
		for _, ip := range ips {
			recs = append(recs, libdns.Address{Name: "www", TTL: time.Hour, IP: mustAddr(t, ip)})
		}
		if _, err := p.SetRecords(ctx, "example.com.", recs); err != nil {
			t.Fatal(err)
		}
	}
	s, _ := f.set("www", "A")
	if len(s.RData) != 1 || s.RData[0] != "192.0.2.3" || s.TTL != 3600 {
		t.Fatalf("got %+v", s)
	}

	_, err := p.SetRecords(ctx, "example.com.", []libdns.Record{
		libdns.Address{Name: "www", TTL: time.Hour, IP: mustAddr(t, "192.0.2.4")},
		libdns.Address{Name: "www", TTL: time.Minute, IP: mustAddr(t, "192.0.2.5")},
	})
	if err == nil {
		t.Fatal("mixed TTLs in one set must be rejected")
	}
}

func TestGetRecordsReturnsTypedRecords(t *testing.T) {
	_, p := newFakeAPI(t)
	ctx := context.Background()
	if _, err := p.SetRecords(ctx, "example.com.", []libdns.Record{libdns.TXT{Name: "@", TTL: 5 * time.Minute, Text: "v=spf1 -all"}}); err != nil {
		t.Fatal(err)
	}
	recs, err := p.GetRecords(ctx, "example.com.")
	if err != nil {
		t.Fatal(err)
	}
	var txt *libdns.TXT
	ns := 0
	for _, r := range recs {
		switch v := r.(type) {
		case libdns.TXT:
			txt = &v
		case libdns.NS:
			ns++
		}
	}
	if txt == nil || txt.Text != "v=spf1 -all" || txt.TTL != 5*time.Minute {
		t.Fatalf("TXT not returned as libdns.TXT: %v", recs)
	}
	if ns != 2 {
		t.Fatalf("want 2 NS records, got %d", ns)
	}
}

func TestTXTQuotingRoundTrip(t *testing.T) {
	long := strings.Repeat("x", 300) + `with "quotes" and \backslash` + "\x01"
	for _, text := range []string{"", "simple", `a "b" c`, long} {
		q := quoteTXT(text)
		for _, part := range strings.Split(q, `" "`) {
			if len(part) > maxTXTString+2+40 {
				t.Fatalf("character-string too long: %d", len(part))
			}
		}
		if got := unquoteTXT(q); got != text {
			t.Fatalf("round trip of %q: got %q via %s", text, got, q)
		}
	}
	if got := unquoteTXT(`"abc" "def"`); got != "abcdef" {
		t.Fatalf("got %q", got)
	}
}

func TestRetriesOn503(t *testing.T) {
	f, p := newFakeAPI(t)
	f.fail503 = 2
	if _, err := p.ListZones(context.Background()); err != nil {
		t.Fatalf("want success after retries, got %v", err)
	}
	f.fail503 = 10
	_, err := p.ListZones(context.Background())
	var apiErr *APIError
	if err == nil || !errorsAs(err, &apiErr) || apiErr.StatusCode != 503 {
		t.Fatalf("want 503 after giving up, got %v", err)
	}
}

func TestOrganizationHeaderAndUnknownZone(t *testing.T) {
	f, p := newFakeAPI(t)
	p.OrganizationID = "org-123"
	if _, err := p.GetRecords(context.Background(), "unknown.org."); err == nil {
		t.Fatal("unknown zone must fail")
	}
	if f.orgSeen != "org-123" {
		t.Fatalf("X-Organization-ID not sent, got %q", f.orgSeen)
	}
}

func TestZonesAreMatchedExactly(t *testing.T) {
	_, p := newFakeAPI(t)
	zones, err := p.ListZones(context.Background())
	if err != nil || len(zones) != 2 || zones[0].Name != "example.com." {
		t.Fatalf("zones=%v err=%v", zones, err)
	}
	// sub.example.com is its own zone (z2), which the fake does not serve.
	if _, err := p.GetRecords(context.Background(), "sub.example.com."); err == nil {
		t.Fatal("want the sub.example.com zone id, not example.com's")
	}
}

func TestMissingToken(t *testing.T) {
	t.Setenv(EnvAPIToken, "")
	p := &Provider{BaseURL: "http://127.0.0.1:1"}
	if _, err := p.ListZones(context.Background()); err == nil || !strings.Contains(err.Error(), "no API token") {
		t.Fatalf("got %v", err)
	}
}

func mustAddr(t *testing.T, s string) netip.Addr {
	t.Helper()
	a, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func errorsAs(err error, target any) bool { return errors.As(err, target) }

func TestTTLIsFittedToAPIRange(t *testing.T) {
	f, p := newFakeAPI(t)
	ctx := context.Background()
	for _, c := range []struct {
		ttl  time.Duration
		want int
	}{{0, 30}, {10 * time.Second, 30}, {time.Hour, 3600}, {72 * time.Hour, 86400}} {
		name := "ttl" + strconv.Itoa(c.want)
		if _, err := p.SetRecords(ctx, "example.com.", []libdns.Record{libdns.TXT{Name: name, TTL: c.ttl, Text: "x"}}); err != nil {
			t.Fatalf("ttl %v: %v", c.ttl, err)
		}
		if s, _ := f.set(name, "TXT"); s.TTL != c.want {
			t.Fatalf("ttl %v: stored %d, want %d", c.ttl, s.TTL, c.want)
		}
	}
}

func TestSvcbParamsInKeyOrder(t *testing.T) {
	got, err := toRData("HTTPS", "1 . port=443 ipv6hint=2001:db8::1 alpn=h2,h3 ipv4hint=192.0.2.1,192.0.2.2")
	if err != nil {
		t.Fatal(err)
	}
	if want := "1 . alpn=h2,h3 port=443 ipv4hint=192.0.2.1,192.0.2.2 ipv6hint=2001:db8::1"; got != want {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
	if got, _ := toRData("SVCB", "0 svc.example.com."); got != "0 svc.example.com." {
		t.Fatalf("alias mode: %q", got)
	}
}
