package muumuu

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/libdns/libdns"
)

func txt(name, text string) libdns.TXT { return libdns.TXT{Name: name, Text: text} }

// values returns the values of the API records that match (name, type).
func (f *fakeAPI) values(fqdn, typ string) []string {
	var out []string
	for _, r := range f.snapshot() {
		if r.FQDN == fqdn && r.Type == typ {
			out = append(out, r.Value)
		}
	}
	return out
}

func TestDeleteRecords_OnlyMatchingValueOfTwoTXT(t *testing.T) {
	f := newFakeAPI(t)
	f.add("_acme-challenge.example.com.", "TXT", "token-a", nil)
	f.add("_acme-challenge.example.com.", "TXT", "token-b", nil)
	p := f.newProvider()

	deleted, err := p.DeleteRecords(context.Background(), "example.com.", []libdns.Record{txt("_acme-challenge", "token-a")})
	mustf(t, err, "DeleteRecords")
	if len(deleted) != 1 {
		t.Fatalf("deleted = %d records, want 1", len(deleted))
	}
	if got := deleted[0].(libdns.TXT); got.Text != "token-a" || got.Name != "_acme-challenge" {
		t.Errorf("deleted = %+v", got)
	}
	if got := f.values("_acme-challenge.example.com.", "TXT"); !reflect.DeepEqual(got, []string{"token-b"}) {
		t.Errorf("remaining = %v, want [token-b]", got)
	}
}

func TestDeleteRecords_DoesNotDeleteDifferentValue(t *testing.T) {
	f := newFakeAPI(t)
	f.add("_acme-challenge.example.com.", "TXT", "token-a", nil)
	p := f.newProvider()

	deleted, err := p.DeleteRecords(context.Background(), "example.com", []libdns.Record{txt("_acme-challenge", "other")})
	mustf(t, err, "DeleteRecords")
	if len(deleted) != 0 {
		t.Errorf("deleted = %v, want none", deleted)
	}
	if n := f.requests("DELETE"); n != 0 {
		t.Errorf("DELETE requests = %d, want 0", n)
	}
	if len(f.snapshot()) != 1 {
		t.Errorf("record was removed")
	}
}

func TestDeleteRecords_EmptyValueDeletesAllOfNameAndType(t *testing.T) {
	f := newFakeAPI(t)
	f.add("www.example.com.", "TXT", "a", nil)
	f.add("www.example.com.", "TXT", "b", nil)
	f.add("www.example.com.", "A", "192.0.2.1", nil)
	f.add("other.example.com.", "TXT", "c", nil)
	p := f.newProvider()

	deleted, err := p.DeleteRecords(context.Background(), "example.com.", []libdns.Record{libdns.RR{Name: "www", Type: "TXT"}})
	mustf(t, err, "DeleteRecords")
	if len(deleted) != 2 {
		t.Fatalf("deleted = %d, want 2", len(deleted))
	}
	left := f.snapshot()
	if len(left) != 2 {
		t.Fatalf("remaining = %+v, want A www and TXT other", left)
	}
}

func TestDeleteRecords_RejectsEmptyName(t *testing.T) {
	f := newFakeAPI(t)
	f.add("example.com.", "TXT", "a", nil)
	p := f.newProvider()
	_, err := p.DeleteRecords(context.Background(), "example.com.", []libdns.Record{libdns.RR{Type: "TXT"}})
	if err == nil {
		t.Fatal("expected an error for an empty name")
	}
	if f.totalRequests() != 0 {
		t.Errorf("API was called")
	}
}

func TestDeleteRecords_IgnoresTTLAndMatchesHostnameTrailingDot(t *testing.T) {
	f := newFakeAPI(t)
	f.add("www.example.com.", "CNAME", "target.example.net", nil)
	f.add("example.com.", "MX", "mx.example.net", intp(10))
	f.add("example.com.", "MX", "mx2.example.net", intp(20))
	p := f.newProvider()

	deleted, err := p.DeleteRecords(context.Background(), "example.com.", []libdns.Record{
		libdns.CNAME{Name: "www", TTL: 42 * time.Second, Target: "target.example.net."},
		// An MX record with a different priority is not deleted.
		libdns.MX{Name: "@", Preference: 20, Target: "mx.example.net."},
		libdns.MX{Name: "@", Preference: 20, Target: "mx2.example.net"},
	})
	mustf(t, err, "DeleteRecords")
	if len(deleted) != 2 {
		t.Fatalf("deleted = %d, want 2: %+v", len(deleted), deleted)
	}
	left := f.snapshot()
	if len(left) != 1 || left[0].Value != "mx.example.net" {
		t.Errorf("remaining = %+v", left)
	}
}

func TestDeleteRecords_NotFoundIsTreatedAsDeleted(t *testing.T) {
	f := newFakeAPI(t)
	f.add("a.example.com.", "A", "192.0.2.1", nil)
	f.hook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodDelete {
			f.mu.Lock()
			f.records = nil // Simulates a record that someone else deleted first.
			f.mu.Unlock()
		}
		return false
	}
	p := f.newProvider()
	deleted, err := p.DeleteRecords(context.Background(), "example.com", []libdns.Record{libdns.Address{Name: "a", IP: netip.MustParseAddr("192.0.2.1")}})
	mustf(t, err, "DeleteRecords")
	if len(deleted) != 1 {
		t.Errorf("deleted = %d, want 1", len(deleted))
	}
}

func TestGetRecords_Pagination250(t *testing.T) {
	f := newFakeAPI(t)
	for i := 0; i < 250; i++ {
		f.add(fmt.Sprintf("h%d.example.com.", i), "A", fmt.Sprintf("192.0.2.%d", i%250+1), nil)
	}
	p := f.newProvider()
	recs, err := p.GetRecords(context.Background(), "example.com.")
	mustf(t, err, "GetRecords")
	if len(recs) != 250 {
		t.Fatalf("len = %d, want 250", len(recs))
	}
	if n := f.requests("GET /me/domains/" + testDomainID + "/dns-records"); n != 3 {
		t.Errorf("list requests = %d, want 3", n)
	}
	if got := recs[249].(libdns.Address); got.Name != "h249" || got.TTL != 3600*time.Second {
		t.Errorf("last = %+v", got)
	}
}

func TestGetRecords_TypeConversion(t *testing.T) {
	f := newFakeAPI(t)
	f.add("example.com.", "MX", "aspmx.l.google.com", intp(1))
	f.add("www.example.com.", "CNAME", "target.example.net", nil)
	f.add("example.com.", "NS", "ns1.example.net", nil)
	f.add("example.com.", "TXT", "v=spf1 -all", nil)
	f.add("example.com.", "AAAA", "2001:db8::1", nil)
	f.add("alias.example.com.", "ALIAS", "lb.example.net", nil)
	f.add("_sip._tcp.example.com.", "SRV", "10 5 5060 sip.example.net", nil)
	f.add("example.com.", "CAA", `0 issue "letsencrypt.org"`, nil)
	p := f.newProvider()

	recs, err := p.GetRecords(context.Background(), "example.com")
	mustf(t, err, "GetRecords")
	want := []libdns.Record{
		libdns.MX{Name: "@", TTL: time.Hour, Preference: 1, Target: "aspmx.l.google.com."},
		libdns.CNAME{Name: "www", TTL: time.Hour, Target: "target.example.net."},
		libdns.NS{Name: "@", TTL: time.Hour, Target: "ns1.example.net."},
		libdns.TXT{Name: "@", TTL: time.Hour, Text: "v=spf1 -all"},
		libdns.Address{Name: "@", TTL: time.Hour, IP: netip.MustParseAddr("2001:db8::1")},
		libdns.RR{Name: "alias", TTL: time.Hour, Type: "ALIAS", Data: "lb.example.net."},
		libdns.RR{Name: "_sip._tcp", TTL: time.Hour, Type: "SRV", Data: "10 5 5060 sip.example.net"},
		libdns.RR{Name: "@", TTL: time.Hour, Type: "CAA", Data: `0 issue "letsencrypt.org"`},
	}
	if !reflect.DeepEqual(recs, want) {
		t.Errorf("got  %#v\nwant %#v", recs, want)
	}
}

func TestAppendRecords_SendsAPIForm(t *testing.T) {
	f := newFakeAPI(t)
	p := f.newProvider()
	in := []libdns.Record{
		libdns.MX{Name: "@", TTL: 60 * time.Second, Preference: 10, Target: "mail.example.net."},
		libdns.CNAME{Name: "www", Target: "target.example.net."},
		libdns.NS{Name: "sub", Target: "ns.example.net."},
		libdns.TXT{Name: "_acme-challenge", Text: `quote " and ' inside`},
		libdns.Address{Name: "a", IP: netip.MustParseAddr("192.0.2.1")},
		libdns.RR{Name: "alias", Type: "ALIAS", Data: "lb.example.net."},
	}
	out, err := p.AppendRecords(context.Background(), "example.com.", in)
	mustf(t, err, "AppendRecords")
	if len(out) != len(in) {
		t.Fatalf("returned %d records for %d inputs", len(out), len(in))
	}
	wantBodies := []string{
		`{"fqdn":"example.com.","type":"MX","value":"mail.example.net","priority":10}`,
		`{"fqdn":"www.example.com.","type":"CNAME","value":"target.example.net"}`,
		`{"fqdn":"sub.example.com.","type":"NS","value":"ns.example.net"}`,
		`{"fqdn":"_acme-challenge.example.com.","type":"TXT","value":"quote \" and ' inside"}`,
		`{"fqdn":"a.example.com.","type":"A","value":"192.0.2.1"}`,
		`{"fqdn":"alias.example.com.","type":"ALIAS","value":"lb.example.net"}`,
	}
	for i, w := range wantBodies {
		if got := strings.TrimSpace(f.bodyList()[i]); got != w {
			t.Errorf("body %d = %s\nwant      %s", i, got, w)
		}
	}
	// The result carries the TTL the API reports (3600 seconds).
	if mx := out[0].(libdns.MX); mx.TTL != time.Hour || mx.Target != "mail.example.net." || mx.Preference != 10 || mx.Name != "@" {
		t.Errorf("mx = %+v", mx)
	}
	if cn := out[1].(libdns.CNAME); cn.Target != "target.example.net." || cn.Name != "www" {
		t.Errorf("cname = %+v", cn)
	}
}

func TestAppendRecords_NameConversion(t *testing.T) {
	f := newFakeAPI(t)
	p := f.newProvider()
	names := map[string]string{
		"@":                "example.com.",
		"":                 "example.com.",
		"a.b.c.d":          "a.b.c.d.example.com.",
		"*":                "*.example.com.",
		"*.sub":            "*.sub.example.com.",
		"_dmarc":           "_dmarc.example.com.",
		"_a._b.c":          "_a._b.c.example.com.",
		"www.example.com.": "www.example.com.",
	}
	for name, wantFQDN := range names {
		out, err := p.AppendRecords(context.Background(), "Example.COM", []libdns.Record{txt(name, "v-"+name)})
		mustf(t, err, "AppendRecords(%q)", name)
		if len(f.values(wantFQDN, "TXT")) == 0 {
			t.Errorf("name %q: no TXT at %s", name, wantFQDN)
		}
		wantRel := name
		if name == "" {
			wantRel = "@"
		}
		if name == "www.example.com." {
			wantRel = "www"
		}
		if got := out[0].(libdns.TXT).Name; got != wantRel {
			t.Errorf("name %q: returned name = %q, want %q", name, got, wantRel)
		}
	}
}

func TestAppendRecords_ConflictReturnsExisting(t *testing.T) {
	f := newFakeAPI(t)
	id := f.add("_acme-challenge.example.com.", "TXT", "same", nil)
	f.add("_acme-challenge.example.com.", "TXT", "different", nil)
	p := f.newProvider()
	out, err := p.AppendRecords(context.Background(), "example.com.", []libdns.Record{txt("_acme-challenge", "same")})
	mustf(t, err, "AppendRecords")
	if len(out) != 1 || out[0].(libdns.TXT).Text != "same" {
		t.Fatalf("out = %+v", out)
	}
	if len(f.snapshot()) != 2 {
		t.Errorf("records = %d, want 2", len(f.snapshot()))
	}
	_ = id
	// Passing the result straight to DeleteRecords deletes only that one record.
	_, err = p.DeleteRecords(context.Background(), "example.com.", out)
	mustf(t, err, "DeleteRecords")
	if got := f.values("_acme-challenge.example.com.", "TXT"); !reflect.DeepEqual(got, []string{"different"}) {
		t.Errorf("remaining = %v", got)
	}
}

func TestAppendRecords_ConflictWithoutMatchIsError(t *testing.T) {
	f := newFakeAPI(t)
	f.hook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodPost {
			writeErr(w, http.StatusConflict, "conflict", "cname conflict")
			return true
		}
		return false
	}
	p := f.newProvider()
	_, err := p.AppendRecords(context.Background(), "example.com.", []libdns.Record{txt("x", "y")})
	if err == nil || !strings.Contains(err.Error(), "conflict") {
		t.Fatalf("err = %v", err)
	}
}

func TestAppendRecords_PartialFailureKeepsCreated(t *testing.T) {
	f := newFakeAPI(t)
	f.hook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodPost && f.requests("POST") == 2 {
			writeErr(w, http.StatusUnprocessableEntity, "validation_error", "bad value")
			return true
		}
		return false
	}
	p := f.newProvider()
	out, err := p.AppendRecords(context.Background(), "example.com.", []libdns.Record{txt("a", "1"), txt("b", "2"), txt("c", "3")})
	if err == nil {
		t.Fatal("expected an error")
	}
	if len(out) != 1 || len(f.snapshot()) != 1 {
		t.Errorf("out = %d, records = %d; want 1 and 1", len(out), len(f.snapshot()))
	}
}

func TestAppendRecords_UnsupportedAndInvalidInputsDoNotCallAPI(t *testing.T) {
	f := newFakeAPI(t)
	p := f.newProvider()
	cases := map[string][]libdns.Record{
		"SRV":          {libdns.SRV{Service: "sip", Transport: "tcp", Name: "@", Target: "t.example.net."}},
		"CAA":          {libdns.CAA{Name: "@", Tag: "issue", Value: "x"}},
		"empty type":   {libdns.RR{Name: "a", Data: "x"}},
		"bad ip":       {libdns.RR{Name: "a", Type: "A", Data: "not-an-ip"}},
		"A with v6":    {libdns.RR{Name: "a", Type: "A", Data: "2001:db8::1"}},
		"bad mx":       {libdns.RR{Name: "a", Type: "MX", Data: "mail.example.net."}},
		"empty txt":    {txt("a", "")},
		"second input": {txt("ok", "ok"), libdns.RR{Name: "a", Type: "HTTPS", Data: "1 ."}},
	}
	for name, in := range cases {
		if _, err := p.AppendRecords(context.Background(), "example.com.", in); err == nil {
			t.Errorf("%s: expected an error", name)
		}
		if _, err := p.SetRecords(context.Background(), "example.com.", in); err == nil {
			t.Errorf("%s (Set): expected an error", name)
		}
	}
	if n := f.totalRequests(); n != 0 {
		t.Errorf("API was called %d times", n)
	}
}

func TestEmptyTokenDoesNotCallAPI(t *testing.T) {
	f := newFakeAPI(t)
	p := &Provider{baseURL: f.srv.URL}
	ctx := context.Background()
	recs := []libdns.Record{txt("a", "b")}
	if _, err := p.GetRecords(ctx, "example.com"); err == nil {
		t.Error("GetRecords: expected an error")
	}
	if _, err := p.AppendRecords(ctx, "example.com", recs); err == nil {
		t.Error("AppendRecords: expected an error")
	}
	if _, err := p.SetRecords(ctx, "example.com", recs); err == nil {
		t.Error("SetRecords: expected an error")
	}
	if _, err := p.DeleteRecords(ctx, "example.com", recs); err == nil {
		t.Error("DeleteRecords: expected an error")
	}
	if _, err := p.ListZones(ctx); err == nil {
		t.Error("ListZones: expected an error")
	}
	if f.totalRequests() != 0 {
		t.Errorf("API was called")
	}
}

func TestSetRecords_LeavesOtherNamesAndTypesAlone(t *testing.T) {
	f := newFakeAPI(t)
	f.add("www.example.com.", "A", "192.0.2.1", nil)
	f.add("www.example.com.", "A", "192.0.2.2", nil)
	f.add("www.example.com.", "TXT", "keep-me", nil)
	f.add("other.example.com.", "A", "192.0.2.9", nil)
	p := f.newProvider()

	out, err := p.SetRecords(context.Background(), "example.com.", []libdns.Record{
		libdns.Address{Name: "www", IP: netip.MustParseAddr("192.0.2.2")},
		libdns.Address{Name: "www", IP: netip.MustParseAddr("192.0.2.3")},
	})
	mustf(t, err, "SetRecords")
	if len(out) != 2 {
		t.Fatalf("out = %+v", out)
	}
	if got := f.values("www.example.com.", "A"); !reflect.DeepEqual(got, []string{"192.0.2.2", "192.0.2.3"}) {
		t.Errorf("www A = %v", got)
	}
	if got := f.values("www.example.com.", "TXT"); !reflect.DeepEqual(got, []string{"keep-me"}) {
		t.Errorf("www TXT = %v", got)
	}
	if got := f.values("other.example.com.", "A"); !reflect.DeepEqual(got, []string{"192.0.2.9"}) {
		t.Errorf("other A = %v", got)
	}
	// Records that already have the same value are left alone (one POST, one DELETE).
	if f.requests("POST") != 1 || f.requests("DELETE") != 1 {
		t.Errorf("POST = %d, DELETE = %d", f.requests("POST"), f.requests("DELETE"))
	}
}

func TestSetRecords_AddsBeforeDeleting(t *testing.T) {
	f := newFakeAPI(t)
	f.add("www.example.com.", "A", "192.0.2.1", nil)
	p := f.newProvider()
	_, err := p.SetRecords(context.Background(), "example.com.", []libdns.Record{
		libdns.Address{Name: "www", IP: netip.MustParseAddr("192.0.2.5")},
	})
	mustf(t, err, "SetRecords")
	post, del := -1, -1
	for i, l := range f.logs() {
		if strings.HasPrefix(l, "POST") {
			post = i
		}
		if strings.HasPrefix(l, "DELETE") {
			del = i
		}
	}
	if post < 0 || del < 0 || post > del {
		t.Errorf("order wrong: POST at %d, DELETE at %d (%v)", post, del, f.logs())
	}
}

func TestSetRecords_CNAMEUsesPatch(t *testing.T) {
	f := newFakeAPI(t)
	id := f.add("www.example.com.", "CNAME", "old.example.net", nil)
	p := f.newProvider()
	out, err := p.SetRecords(context.Background(), "example.com.", []libdns.Record{libdns.CNAME{Name: "www", Target: "new.example.net."}})
	mustf(t, err, "SetRecords")
	if f.requests("PATCH") != 1 || f.requests("POST") != 0 || f.requests("DELETE") != 0 {
		t.Errorf("log = %v", f.logs())
	}
	got := f.snapshot()
	if len(got) != 1 || got[0].ID != id || got[0].Value != "new.example.net" {
		t.Errorf("records = %+v", got)
	}
	if cn := out[0].(libdns.CNAME); cn.Target != "new.example.net." {
		t.Errorf("out = %+v", cn)
	}

	// Nothing is called when the value is the same.
	before := f.totalRequests()
	_, err = p.SetRecords(context.Background(), "example.com.", []libdns.Record{libdns.CNAME{Name: "www", Target: "new.example.net"}})
	mustf(t, err, "SetRecords (same)")
	if f.requests("PATCH") != 1 || f.requests("POST") != 0 {
		t.Errorf("unexpected writes: %v", f.logs()[before:])
	}
}

func TestSetRecords_CNAMENewAndTooMany(t *testing.T) {
	f := newFakeAPI(t)
	p := f.newProvider()
	_, err := p.SetRecords(context.Background(), "example.com.", []libdns.Record{libdns.CNAME{Name: "www", Target: "a.example.net."}})
	mustf(t, err, "SetRecords")
	if f.requests("POST") != 1 {
		t.Errorf("log = %v", f.logs())
	}
	n := f.totalRequests()
	_, err = p.SetRecords(context.Background(), "example.com.", []libdns.Record{
		libdns.CNAME{Name: "x", Target: "a.example.net."},
		libdns.CNAME{Name: "x", Target: "b.example.net."},
	})
	if err == nil {
		t.Error("expected an error for two CNAME values")
	}
	if f.totalRequests() != n {
		t.Error("API was called for invalid input")
	}
}

func TestListZones(t *testing.T) {
	f := newFakeAPI(t)
	p := f.newProvider()
	zones, err := p.ListZones(context.Background())
	mustf(t, err, "ListZones")
	if !reflect.DeepEqual(zones, []libdns.Zone{{Name: "example.com."}, {Name: "example.net."}}) {
		t.Errorf("zones = %+v", zones)
	}
}

func TestDomainResolution(t *testing.T) {
	f := newFakeAPI(t)
	f.add("a.example.com.", "A", "192.0.2.1", nil)
	p := f.newProvider()

	// A zone that is not a registered domain (including a delegated subzone) is an error; no parent zone is guessed.
	for _, zone := range []string{"sub.example.com.", "example.org", ""} {
		if _, err := p.GetRecords(context.Background(), zone); err == nil {
			t.Errorf("zone %q: expected an error", zone)
		}
	}
	if f.requests("GET /me/domains/") != 0 {
		t.Error("records were requested for an unknown zone")
	}

	// The resolved ID is cached and dropped on a 404.
	base := countDomainLookups(f)
	for i := 0; i < 3; i++ {
		_, err := p.GetRecords(context.Background(), "example.com.")
		mustf(t, err, "GetRecords")
	}
	if lookups := countDomainLookups(f) - base; lookups != 1 {
		t.Errorf("domain lookups for example.com = %d, want 1 (cached)", lookups)
	}
	f.hook = func(w http.ResponseWriter, r *http.Request) bool {
		if strings.Contains(r.URL.Path, "/dns-records") {
			writeErr(w, http.StatusNotFound, "not_found", "domain not found")
			return true
		}
		return false
	}
	if _, err := p.GetRecords(context.Background(), "example.com."); err == nil {
		t.Fatal("expected an error")
	}
	f.hook = nil
	before := countDomainLookups(f)
	_, err := p.GetRecords(context.Background(), "example.com.")
	mustf(t, err, "GetRecords after 404")
	if countDomainLookups(f) != before+1 {
		t.Error("domain ID cache was not dropped after 404")
	}
}

// countDomainLookups counts the calls to the domain list API.
func countDomainLookups(f *fakeAPI) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, l := range f.log {
		if l == "GET /me/domains" {
			n++
		}
	}
	return n
}

func TestErrors_Unauthorized(t *testing.T) {
	f := newFakeAPI(t)
	p := f.newProvider()
	p.APIToken = "wrong-" + testToken
	_, err := p.GetRecords(context.Background(), "example.com.")
	if err == nil {
		t.Fatal("expected an error")
	}
	if !strings.Contains(err.Error(), "invalid, expired, or lacks") {
		t.Errorf("err = %v", err)
	}
	if strings.Contains(err.Error(), p.APIToken) {
		t.Errorf("error contains the token: %v", err)
	}
	if f.totalRequests() != 1 {
		t.Errorf("401 was retried: %d requests", f.totalRequests())
	}
}

func TestErrors_ForbiddenIsNotRetried(t *testing.T) {
	f := newFakeAPI(t)
	f.hook = func(w http.ResponseWriter, r *http.Request) bool {
		writeErr(w, http.StatusForbidden, "forbidden", "missing scope")
		return true
	}
	_, err := f.newProvider().GetRecords(context.Background(), "example.com.")
	if err == nil || !strings.Contains(err.Error(), "invalid, expired, or lacks") {
		t.Errorf("err = %v", err)
	}
	if f.totalRequests() != 1 {
		t.Errorf("requests = %d", f.totalRequests())
	}
}

func TestErrors_TokenNotLeaked(t *testing.T) {
	f := newFakeAPI(t)
	f.hook = func(w http.ResponseWriter, r *http.Request) bool {
		// Even if the response echoes the token, the error text must not contain it.
		writeErr(w, http.StatusUnprocessableEntity, "validation_error", "bad token "+testToken)
		return true
	}
	p := f.newProvider()
	for name, fn := range map[string]func() error{
		"get": func() error { _, err := p.GetRecords(context.Background(), "example.com."); return err },
		"append": func() error {
			_, err := p.AppendRecords(context.Background(), "example.com.", []libdns.Record{txt("a", "b")})
			return err
		},
		"delete": func() error {
			_, err := p.DeleteRecords(context.Background(), "example.com.", []libdns.Record{txt("a", "b")})
			return err
		},
		"zones": func() error { _, err := p.ListZones(context.Background()); return err },
	} {
		err := fn()
		if err == nil {
			t.Errorf("%s: expected an error", name)
			continue
		}
		if strings.Contains(err.Error(), testToken) {
			t.Errorf("%s: error contains the token: %v", name, err)
		}
	}

	// The text of a connection error does not contain the token either.
	f.srv.Close()
	_, err := p.GetRecords(context.Background(), "example.com.")
	if err == nil || strings.Contains(err.Error(), testToken) {
		t.Errorf("connection error = %v", err)
	}
}

func TestErrors_RateLimit(t *testing.T) {
	t.Run("retries once when Retry-After is short", func(t *testing.T) {
		f := newFakeAPI(t)
		f.add("a.example.com.", "A", "192.0.2.1", nil)
		var mu sync.Mutex
		limited := false
		f.hook = func(w http.ResponseWriter, r *http.Request) bool {
			mu.Lock()
			defer mu.Unlock()
			if !limited && strings.HasSuffix(r.URL.Path, "/dns-records") {
				limited = true
				w.Header().Set("Retry-After", "0")
				writeErr(w, http.StatusTooManyRequests, "rate_limit_exceeded", "slow down")
				return true
			}
			return false
		}
		recs, err := f.newProvider().GetRecords(context.Background(), "example.com.")
		mustf(t, err, "GetRecords")
		if len(recs) != 1 {
			t.Errorf("recs = %d", len(recs))
		}
	})
	t.Run("retries POST once on 429", func(t *testing.T) {
		f := newFakeAPI(t)
		var mu sync.Mutex
		limited := false
		f.hook = func(w http.ResponseWriter, r *http.Request) bool {
			mu.Lock()
			defer mu.Unlock()
			if r.Method == http.MethodPost && !limited {
				limited = true
				w.Header().Set("Retry-After", "0")
				writeErr(w, http.StatusTooManyRequests, "rate_limit_exceeded", "slow down")
				return true
			}
			return false
		}
		out, err := f.newProvider().AppendRecords(context.Background(), "example.com.", []libdns.Record{txt("a", "b")})
		mustf(t, err, "AppendRecords")
		if len(out) != 1 || len(f.snapshot()) != 1 {
			t.Errorf("out = %d, records = %d", len(out), len(f.snapshot()))
		}
		if !strings.Contains(f.bodyList()[len(f.bodyList())-1], `"value":"b"`) {
			t.Errorf("body was not resent: %v", f.bodyList())
		}
	})
	t.Run("fails when Retry-After is too long", func(t *testing.T) {
		f := newFakeAPI(t)
		f.hook = func(w http.ResponseWriter, r *http.Request) bool {
			w.Header().Set("Retry-After", "6")
			writeErr(w, http.StatusTooManyRequests, "rate_limit_exceeded", "slow down")
			return true
		}
		_, err := f.newProvider().GetRecords(context.Background(), "example.com.")
		if err == nil || !strings.Contains(err.Error(), "rate_limit_exceeded") {
			t.Fatalf("err = %v", err)
		}
		if f.totalRequests() != 1 {
			t.Errorf("requests = %d, want 1", f.totalRequests())
		}
	})
	t.Run("retries only once", func(t *testing.T) {
		f := newFakeAPI(t)
		f.hook = func(w http.ResponseWriter, r *http.Request) bool {
			w.Header().Set("Retry-After", "0")
			writeErr(w, http.StatusTooManyRequests, "rate_limit_exceeded", "slow down")
			return true
		}
		_, err := f.newProvider().GetRecords(context.Background(), "example.com.")
		if err == nil {
			t.Fatal("expected an error")
		}
		if f.totalRequests() != 2 {
			t.Errorf("requests = %d, want 2", f.totalRequests())
		}
	})
}

func TestErrors_ServerError(t *testing.T) {
	t.Run("GET is retried up to 3 times", func(t *testing.T) {
		f := newFakeAPI(t)
		f.add("a.example.com.", "A", "192.0.2.1", nil)
		var mu sync.Mutex
		fails := 3
		f.hook = func(w http.ResponseWriter, r *http.Request) bool {
			mu.Lock()
			defer mu.Unlock()
			if strings.HasSuffix(r.URL.Path, "/dns-records") && fails > 0 {
				fails--
				writeErr(w, http.StatusInternalServerError, "internal_error", "boom")
				return true
			}
			return false
		}
		recs, err := f.newProvider().GetRecords(context.Background(), "example.com.")
		mustf(t, err, "GetRecords")
		if len(recs) != 1 {
			t.Errorf("recs = %d", len(recs))
		}
	})
	t.Run("GET gives up after 3 retries", func(t *testing.T) {
		f := newFakeAPI(t)
		f.hook = func(w http.ResponseWriter, r *http.Request) bool {
			if strings.HasSuffix(r.URL.Path, "/dns-records") {
				writeErr(w, http.StatusBadGateway, "bad_gateway", "boom")
				return true
			}
			return false
		}
		_, err := f.newProvider().GetRecords(context.Background(), "example.com.")
		if err == nil || !strings.Contains(err.Error(), "502") {
			t.Fatalf("err = %v", err)
		}
		if n := f.requests("GET /me/domains/"); n != 4 {
			t.Errorf("attempts = %d, want 4", n)
		}
	})
	t.Run("DELETE is retried", func(t *testing.T) {
		f := newFakeAPI(t)
		f.add("a.example.com.", "A", "192.0.2.1", nil)
		var mu sync.Mutex
		failed := false
		f.hook = func(w http.ResponseWriter, r *http.Request) bool {
			mu.Lock()
			defer mu.Unlock()
			if r.Method == http.MethodDelete && !failed {
				failed = true
				w.WriteHeader(http.StatusServiceUnavailable)
				return true
			}
			return false
		}
		out, err := f.newProvider().DeleteRecords(context.Background(), "example.com.", []libdns.Record{libdns.RR{Name: "a", Type: "A"}})
		mustf(t, err, "DeleteRecords")
		if len(out) != 1 || len(f.snapshot()) != 0 {
			t.Errorf("out = %d, records = %d", len(out), len(f.snapshot()))
		}
	})
	t.Run("POST is not retried", func(t *testing.T) {
		f := newFakeAPI(t)
		f.hook = func(w http.ResponseWriter, r *http.Request) bool {
			if r.Method == http.MethodPost {
				writeErr(w, http.StatusInternalServerError, "internal_error", "boom")
				return true
			}
			return false
		}
		_, err := f.newProvider().AppendRecords(context.Background(), "example.com.", []libdns.Record{txt("a", "b")})
		if err == nil {
			t.Fatal("expected an error")
		}
		if n := f.requests("POST"); n != 1 {
			t.Errorf("POST attempts = %d, want 1", n)
		}
	})
	t.Run("connection errors are retried for GET only", func(t *testing.T) {
		f := newFakeAPI(t)
		var mu sync.Mutex
		drops := map[string]int{}
		f.hook = func(w http.ResponseWriter, r *http.Request) bool {
			mu.Lock()
			defer mu.Unlock()
			if strings.HasSuffix(r.URL.Path, "/dns-records") {
				drops[r.Method]++
				if drops[r.Method] == 1 {
					hj, _ := w.(http.Hijacker)
					conn, _, _ := hj.Hijack()
					_ = conn.Close()
					return true
				}
			}
			return false
		}
		p := f.newProvider()
		if _, err := p.GetRecords(context.Background(), "example.com."); err != nil {
			t.Errorf("GET should survive one dropped connection: %v", err)
		}
		if _, err := p.AppendRecords(context.Background(), "example.com.", []libdns.Record{txt("a", "b")}); err == nil {
			t.Error("POST should fail on a dropped connection")
		}
		mu.Lock()
		defer mu.Unlock()
		if drops["POST"] != 1 {
			t.Errorf("POST attempts = %d, want 1", drops["POST"])
		}
	})
}

func TestErrors_InvalidJSON(t *testing.T) {
	f := newFakeAPI(t)
	f.hook = func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasSuffix(r.URL.Path, "/dns-records") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data": [ {"id": `))
			return true
		}
		return false
	}
	_, err := f.newProvider().GetRecords(context.Background(), "example.com.")
	if err == nil || !strings.Contains(err.Error(), "decode") {
		t.Errorf("err = %v", err)
	}
}

func TestErrors_ContextCancel(t *testing.T) {
	t.Run("canceled before the call", func(t *testing.T) {
		f := newFakeAPI(t)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := f.newProvider().GetRecords(ctx, "example.com.")
		if !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v, want context.Canceled", err)
		}
	})
	t.Run("canceled during a slow response", func(t *testing.T) {
		f := newFakeAPI(t)
		release := make(chan struct{})
		t.Cleanup(func() { close(release) })
		f.hook = func(w http.ResponseWriter, r *http.Request) bool {
			select {
			case <-release:
			case <-r.Context().Done():
			}
			return true
		}
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, err := f.newProvider().GetRecords(ctx, "example.com.")
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("err = %v, want context.DeadlineExceeded", err)
		}
		if time.Since(start) > 2*time.Second {
			t.Error("did not return promptly")
		}
		if n := f.totalRequests(); n != 1 {
			t.Errorf("requests = %d; a canceled call must not be retried", n)
		}
	})
	t.Run("canceled while backing off", func(t *testing.T) {
		f := newFakeAPI(t)
		f.hook = func(w http.ResponseWriter, r *http.Request) bool {
			w.Header().Set("Retry-After", "5")
			writeErr(w, http.StatusTooManyRequests, "rate_limit_exceeded", "x")
			return true
		}
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, err := f.newProvider().GetRecords(ctx, "example.com.")
		if err == nil || time.Since(start) > 2*time.Second {
			t.Errorf("err = %v after %v", err, time.Since(start))
		}
	})
}

func TestConcurrentAppend(t *testing.T) {
	f := newFakeAPI(t)
	f.postDelay = 5 * time.Millisecond
	p := f.newProvider()

	const n = 20
	var wg sync.WaitGroup
	errs := make(chan error, n+5)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			out, err := p.AppendRecords(context.Background(), "example.com.", []libdns.Record{txt("_acme-challenge", fmt.Sprintf("v%d", i))})
			if err == nil && len(out) != 1 {
				err = fmt.Errorf("returned %d records", len(out))
			}
			errs <- err
		}(i)
	}
	// Also call the non-writing methods concurrently.
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := p.GetRecords(context.Background(), "example.com.")
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		mustf(t, err, "concurrent call")
	}
	if got := len(f.snapshot()); got != n {
		t.Errorf("records = %d, want %d", got, n)
	}
	if m := f.maxInflight.Load(); m != 1 {
		t.Errorf("max concurrent POSTs on one zone = %d, want 1", m)
	}
}

func TestInterfaces(t *testing.T) {
	var p any = new(Provider)
	if _, ok := p.(libdns.ZoneLister); !ok {
		t.Error("ZoneLister is not implemented")
	}
}

func TestAppendRecords_MXSameTargetDifferentPriority(t *testing.T) {
	f := newFakeAPI(t)
	f.add("example.com.", "MX", "mx.example.net", intp(10))
	p := f.newProvider()
	_, err := p.AppendRecords(context.Background(), "example.com.", []libdns.Record{libdns.MX{Name: "@", Preference: 20, Target: "mx.example.net."}})
	if err == nil || !strings.Contains(err.Error(), "different priorities") {
		t.Fatalf("err = %v", err)
	}
	// With the same priority, the existing record is returned.
	out, err := p.AppendRecords(context.Background(), "example.com.", []libdns.Record{libdns.MX{Name: "@", Preference: 10, Target: "MX.example.net."}})
	mustf(t, err, "AppendRecords (same)")
	if len(out) != 1 || out[0].(libdns.MX).Preference != 10 {
		t.Errorf("out = %+v", out)
	}
}

func TestSetRecords_MXChangesPriorityWithPatch(t *testing.T) {
	f := newFakeAPI(t)
	id := f.add("example.com.", "MX", "mx.example.net", intp(10))
	f.add("example.com.", "MX", "old.example.net", intp(30))
	p := f.newProvider()
	out, err := p.SetRecords(context.Background(), "example.com.", []libdns.Record{
		libdns.MX{Name: "@", Preference: 20, Target: "mx.example.net."},
		libdns.MX{Name: "@", Preference: 5, Target: "new.example.net."},
	})
	mustf(t, err, "SetRecords")
	if f.requests("PATCH") != 1 || f.requests("POST") != 1 || f.requests("DELETE") != 1 {
		t.Errorf("log = %v", f.logs())
	}
	if len(out) != 2 || out[0].(libdns.MX).Preference != 20 || out[1].(libdns.MX).Target != "new.example.net." {
		t.Errorf("out = %+v", out)
	}
	var got []string
	for _, r := range f.snapshot() {
		got = append(got, fmt.Sprintf("%d %d %s", r.ID, *r.Priority, r.Value))
	}
	want := []string{fmt.Sprintf("%d 20 mx.example.net", id), fmt.Sprintf("%d 5 new.example.net", id+2)}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("records = %v, want %v", got, want)
	}
}

func TestDeleteRecords_TXTWhitespaceIsNotTrimmed(t *testing.T) {
	f := newFakeAPI(t)
	f.add("t.example.com.", "TXT", " spaced ", nil)
	f.add("t.example.com.", "TXT", "spaced", nil)
	f.add("t.example.com.", "TXT", " ", nil)
	p := f.newProvider()

	// A whitespace-only value matches a whitespace-only TXT record, not everything.
	out, err := p.DeleteRecords(context.Background(), "example.com.", []libdns.Record{txt("t", " ")})
	mustf(t, err, "DeleteRecords (blank)")
	if len(out) != 1 || len(f.snapshot()) != 2 {
		t.Fatalf("out = %d, remaining = %d", len(out), len(f.snapshot()))
	}
	// A value with leading and trailing spaces is compared as-is and can be deleted.
	out, err = p.DeleteRecords(context.Background(), "example.com.", []libdns.Record{txt("t", " spaced ")})
	mustf(t, err, "DeleteRecords (spaced)")
	if len(out) != 1 || !reflect.DeepEqual(f.values("t.example.com.", "TXT"), []string{"spaced"}) {
		t.Errorf("out = %d, remaining = %v", len(out), f.values("t.example.com.", "TXT"))
	}
}

func TestDeleteRecords_HostnameCaseInsensitive(t *testing.T) {
	f := newFakeAPI(t)
	f.add("www.example.com.", "CNAME", "Target.Example.NET", nil)
	p := f.newProvider()
	out, err := p.DeleteRecords(context.Background(), "example.com.", []libdns.Record{libdns.CNAME{Name: "www", Target: "target.example.net."}})
	mustf(t, err, "DeleteRecords")
	if len(out) != 1 || len(f.snapshot()) != 0 {
		t.Errorf("out = %d, remaining = %d", len(out), len(f.snapshot()))
	}
}

func TestLockZone_ContextCancelWhileWaiting(t *testing.T) {
	f := newFakeAPI(t)
	f.postDelay = 500 * time.Millisecond
	p := f.newProvider()
	first := make(chan error, 1)
	go func() {
		_, err := p.AppendRecords(context.Background(), "example.com.", []libdns.Record{txt("a", "1")})
		first <- err
	}()
	// While the first call holds the lock during its POST, the second one waits.
	for i := 0; i < 200 && f.requests("POST") == 0; i++ {
		time.Sleep(5 * time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := p.AppendRecords(ctx, "example.com.", []libdns.Record{txt("b", "2")})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v, want DeadlineExceeded", err)
	}
	if time.Since(start) > 400*time.Millisecond {
		t.Errorf("waited %v for the lock despite cancellation", time.Since(start))
	}
	mustf(t, <-first, "first append")
	if len(f.snapshot()) != 1 {
		t.Errorf("records = %d, want 1", len(f.snapshot()))
	}
}

func TestErrors_DetailsIncluded(t *testing.T) {
	f := newFakeAPI(t)
	long := strings.Repeat("あ", 300)
	f.hook = func(w http.ResponseWriter, r *http.Request) bool {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": map[string]any{
			"code": "validation_error", "message": "invalid",
			"details": []map[string]string{
				{"field": "value", "message": "must be a hostname " + testToken},
				{"field": "priority", "message": long},
			},
		}})
		return true
	}
	_, err := f.newProvider().GetRecords(context.Background(), "example.com.")
	if err == nil {
		t.Fatal("expected an error")
	}
	msg := err.Error()
	if !strings.Contains(msg, "value: must be a hostname [redacted]") || !strings.Contains(msg, "priority: ") {
		t.Errorf("err = %v", msg)
	}
	if strings.Contains(msg, testToken) || strings.Contains(msg, long) || !strings.Contains(msg, "...") {
		t.Errorf("token or long text leaked / not truncated: %v", msg)
	}
}
