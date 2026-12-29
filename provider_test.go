package openprovider

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libdns/libdns"
	"github.com/libdns/openprovider/client"
)

func providerWithClientToken(token string, server *httptest.Server) *Provider {
	p := &Provider{APIURL: server.URL}
	p.clientOnce.Do(func() {
		c := client.NewClient(token, server.URL)
		c.HTTPClient = server.Client()
		p.apiClient = c
	})

	return p
}

func TestProviderGetRecords(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/dns/zones/example.com" || r.URL.Query().Get("with_records") != "true" {
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.String())
		}

		if r.Header.Get("Authorization") != "Bearer secret" {
			t.Fatalf("missing bearer token")
		}

		io.WriteString(w, `{"code":0,"data":{"name":"example.com","records":[{"name":"_acme-challenge.example.com","ttl":120,"type":"TXT","value":"token"}]}}`)
	}))
	defer server.Close()

	p := providerWithClientToken("secret", server)
	records, err := p.GetRecords(context.Background(), "example.com.")
	if err != nil {
		t.Fatal(err)
	}

	if len(records) != 1 {
		t.Fatalf("got %d records", len(records))
	}

	rr := records[0].RR()
	if rr.Name != "_acme-challenge" || rr.Type != "TXT" || rr.Data != "token" || rr.TTL != 120*time.Second {
		t.Fatalf("unexpected record: %#v", rr)
	}
}

func TestProviderCredentialPrecedence(t *testing.T) {
	t.Setenv("OPENPROVIDER_USERNAME", "env-user")
	t.Setenv("OPENPROVIDER_PASSWORD", "env-pass")
	t.Setenv("OPENPROVIDER_IP", "192.0.2.1")

	tests := []struct {
		name     string
		provider *Provider
		wantUser string
		wantPass string
		wantIP   string
	}{
		{
			name:     "explicit fields override environment",
			provider: &Provider{Username: "user", Password: "pass", IP: "192.0.2.2"},
			wantUser: "user",
			wantPass: "pass",
			wantIP:   "192.0.2.2",
		},
		{
			name:     "empty fields use environment",
			provider: &Provider{},
			wantUser: "env-user",
			wantPass: "env-pass",
			wantIP:   "192.0.2.1",
		},
		{
			name:     "explicit username with environment password",
			provider: &Provider{Username: "user"},
			wantUser: "user",
			wantPass: "env-pass",
			wantIP:   "192.0.2.1",
		},
		{
			name:     "environment username with explicit password",
			provider: &Provider{Password: "pass", IP: "192.0.2.2"},
			wantUser: "env-user",
			wantPass: "pass",
			wantIP:   "192.0.2.2",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := tt.provider.client().(*client.Client)
			if c.Username != tt.wantUser {
				t.Errorf("username = %q, want %q", c.Username, tt.wantUser)
			}
			if c.Password != tt.wantPass {
				t.Error("password did not match the expected source")
			}
			if c.IP != tt.wantIP {
				t.Errorf("IP = %q, want %q", c.IP, tt.wantIP)
			}
		})
	}
}

func TestProviderReadsEnvironmentOncePerInstance(t *testing.T) {
	checkConfig := func(p *Provider, username, password, ip string) {
		t.Helper()
		c := p.client().(*client.Client)
		if c.Username != username {
			t.Errorf("username = %q, want %q", c.Username, username)
		}
		if c.Password != password {
			t.Error("unexpected password")
		}
		if c.IP != ip {
			t.Errorf("IP = %q, want %q", c.IP, ip)
		}
	}

	t.Setenv("OPENPROVIDER_USERNAME", "first-user")
	t.Setenv("OPENPROVIDER_PASSWORD", "first-pass")
	t.Setenv("OPENPROVIDER_IP", "192.0.2.1")
	original := &Provider{}
	checkConfig(original, "first-user", "first-pass", "192.0.2.1")

	t.Setenv("OPENPROVIDER_USERNAME", "second-user")
	t.Setenv("OPENPROVIDER_PASSWORD", "second-pass")
	t.Setenv("OPENPROVIDER_IP", "192.0.2.2")
	checkConfig(original, "first-user", "first-pass", "192.0.2.1")
	checkConfig(&Provider{}, "second-user", "second-pass", "192.0.2.2")
}

func TestProviderMissingCredentials(t *testing.T) {
	t.Setenv("OPENPROVIDER_USERNAME", "")
	t.Setenv("OPENPROVIDER_PASSWORD", "")

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected request without credentials: %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer server.Close()

	tests := []struct {
		name     string
		username string
		password string
	}{
		{name: "missing both"},
		{name: "missing username", password: "pass"},
		{name: "missing password", username: "user"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := &Provider{Username: tt.username, Password: tt.password, APIURL: server.URL}
			p.client().(*client.Client).HTTPClient = server.Client()

			_, err := p.ListZones(context.Background())
			const want = "openprovider: username and password are required"
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("ListZones error = %v, want error containing %q", err, want)
			}
		})
	}
}

func TestProviderLogsInWithCredentials(t *testing.T) {
	t.Setenv("OPENPROVIDER_IP", "")

	var loginCalls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/auth/login":
			loginCalls.Add(1)
			if r.Method != http.MethodPost {
				t.Fatalf("unexpected login method: %s", r.Method)
			}

			var body struct {
				IP       string `json:"ip"`
				Password string `json:"password"`
				Username string `json:"username"`
			}

			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}

			if body.Username != "user" || body.Password != "pass" || body.IP != "0.0.0.0" {
				t.Fatalf("unexpected login body: %#v", body)
			}

			io.WriteString(w, `{"code":0,"data":{"token":"logged-in-token"}}`)
		case "/dns/zones/example.com":
			if r.Header.Get("Authorization") != "Bearer logged-in-token" {
				t.Fatalf("missing login token")
			}

			io.WriteString(w, `{"code":0,"data":{"name":"example.com","records":[]}}`)
		default:
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
	}))

	defer server.Close()

	p := &Provider{Username: "user", Password: "pass", APIURL: server.URL}
	p.client().(*client.Client).HTTPClient = server.Client()
	if _, err := p.GetRecords(context.Background(), "example.com"); err != nil {
		t.Fatal(err)
	}

	if _, err := p.GetRecords(context.Background(), "example.com"); err != nil {
		t.Fatal(err)
	}

	if loginCalls.Load() != 1 {
		t.Fatalf("got %d login calls, want 1", loginCalls.Load())
	}
}

func TestProviderAppendRecordsPayload(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut || r.URL.Path != "/dns/zones/example.com" {
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.String())
		}

		var body struct {
			Name    string               `json:"name"`
			Records client.RecordUpdates `json:"records"`
		}

		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}

		if body.Name != "example.com" || len(body.Records.Add) != 1 || body.Records.Add[0].Name != "_acme-challenge" || body.Records.Add[0].TTL != 600 {
			t.Fatalf("unexpected payload: %#v", body)
		}

		io.WriteString(w, `{"code":0,"data":{"success":true}}`)
	}))
	defer server.Close()

	p := providerWithClientToken("secret", server)
	input := libdns.TXT{Name: "_acme-challenge", Text: "token", TTL: 600 * time.Second}
	got, err := p.AppendRecords(context.Background(), "example.com.", []libdns.Record{input})
	if err != nil {
		t.Fatal(err)
	}

	if len(got) != 1 || !strings.EqualFold(got[0].RR().Type, "TXT") {
		t.Fatalf("unexpected result: %#v", got)
	}
}

func TestProviderAppendTXTQuotesValue(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Records client.RecordUpdates `json:"records"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if got := body.Records.Add[0].Value; got != strconv.Quote(`token with "quotes"`) {
			t.Fatalf("TXT value = %q, want quoted value", got)
		}
		io.WriteString(w, `{"code":0,"data":{}}`)
	}))
	t.Cleanup(server.Close)

	p := providerWithClientToken("secret", server)
	input := libdns.TXT{Name: "_acme-challenge", Text: `token with "quotes"`, TTL: 10 * time.Minute}
	got, err := p.AppendRecords(context.Background(), "example.com.", []libdns.Record{input})
	if err != nil {
		t.Fatal(err)
	}
	if got[0].RR().Data != input.Text {
		t.Fatalf("returned TXT value = %q, want %q", got[0].RR().Data, input.Text)
	}
}

func TestProviderSetRecordsReplacesRRset(t *testing.T) {
	var update client.RecordUpdates
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/dns/zones/example.com":
			io.WriteString(w, `{"code":0,"data":{"name":"example.com","records":[{"name":"www.example.com","ttl":60,"type":"A","value":"192.0.2.1"},{"name":"www.example.com","ttl":60,"type":"A","value":"192.0.2.2"},{"name":"www.example.com","ttl":60,"type":"TXT","value":"keep"}]}}`)
		case r.Method == http.MethodPut && r.URL.Path == "/dns/zones/example.com":
			var body struct {
				Records client.RecordUpdates `json:"records"`
			}

			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}

			update = body.Records

			io.WriteString(w, `{"code":0,"data":{}}`)
		default:
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.String())
		}
	}))
	defer server.Close()

	p := providerWithClientToken("secret", server)
	input := libdns.Address{Name: "www", IP: netip.MustParseAddr("192.0.2.3"), TTL: 600 * time.Second}
	got, err := p.SetRecords(context.Background(), "example.com.", []libdns.Record{input})
	if err != nil {
		t.Fatal(err)
	}

	if len(got) != 1 || got[0].RR().Data != "192.0.2.3" {
		t.Fatalf("unexpected result: %#v", got)
	}

	if len(update.Remove) != 1 || len(update.Update) != 1 || update.Update[0].Record.Value != "192.0.2.3" || update.Update[0].OriginalRecord.Value != "192.0.2.1" {
		t.Fatalf("unexpected update: %#v", update)
	}
}

func TestProviderDeleteRecordsHonorsWildcards(t *testing.T) {
	var update client.RecordUpdates
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet:
			io.WriteString(w, `{"code":0,"data":{"name":"example.com","records":[{"name":"www.example.com","ttl":60,"type":"A","value":"192.0.2.1"},{"name":"www.example.com","ttl":120,"type":"A","value":"192.0.2.2"},{"name":"www.example.com","ttl":60,"type":"TXT","value":"keep"}]}}`)
		case r.Method == http.MethodPut:
			var body struct {
				Records client.RecordUpdates `json:"records"`
			}

			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}

			update = body.Records

			io.WriteString(w, `{"code":0,"data":{}}`)
		default:
			t.Fatalf("unexpected method: %s", r.Method)
		}
	}))
	defer server.Close()

	p := providerWithClientToken("secret", server)
	input := libdns.RR{Name: "www", Type: "A"}
	got, err := p.DeleteRecords(context.Background(), "example.com.", []libdns.Record{input})
	if err != nil {
		t.Fatal(err)
	}

	if len(got) != 2 || len(update.Remove) != 2 {
		t.Fatalf("unexpected deletion: got %#v, update %#v", got, update)
	}

	for _, record := range update.Remove {
		if record.Type != "A" || record.Name != "www" {
			t.Fatalf("unexpected removed record: %#v", record)
		}
	}
}

func TestProviderDeleteTXTWildcardKeepsValueEmpty(t *testing.T) {
	var update client.RecordUpdates
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			io.WriteString(w, `{"code":0,"data":{"name":"example.com","records":[{"name":"test.example.com","ttl":600,"type":"TXT","value":"\"one\""},{"name":"test.example.com","ttl":600,"type":"TXT","value":"\"two\""}]}}`)
		case http.MethodPut:
			var body struct {
				Records client.RecordUpdates `json:"records"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			update = body.Records
			io.WriteString(w, `{"code":0,"data":{}}`)
		default:
			t.Fatalf("unexpected method: %s", r.Method)
		}
	}))
	t.Cleanup(server.Close)

	p := providerWithClientToken("secret", server)
	got, err := p.DeleteRecords(context.Background(), "example.com.", []libdns.Record{libdns.RR{Name: "test", Type: "TXT"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || len(update.Remove) != 2 {
		t.Fatalf("unexpected deletion: got %#v, update %#v", got, update)
	}
}

func TestProviderListZones(t *testing.T) {
	var calls int
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Method != http.MethodGet || r.URL.Path != "/dns/zones" || r.URL.Query().Get("limit") != "500" {
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.String())
		}

		io.WriteString(w, `{"code":0,"data":{"total":1,"results":[{"id":7,"name":"example.com"}]}}`)
	}))
	defer server.Close()

	zones, err := providerWithClientToken("secret", server).ListZones(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	if calls != 1 || len(zones) != 1 || zones[0].Name != "example.com" {
		t.Fatalf("unexpected zones: %#v (calls=%d)", zones, calls)
	}
}

func TestProviderHonorsCancellationWhileWaiting(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		io.WriteString(w, `{"code":0,"data":{"name":"example.com","records":[]}}`)
	}))
	defer server.Close()

	p := providerWithClientToken("token", server)
	firstDone := make(chan error, 1)
	go func() {
		_, err := p.GetRecords(context.Background(), "example.com")
		firstDone <- err
	}()
	<-started

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := p.GetRecords(ctx, "example.com"); err != context.Canceled {
		t.Fatalf("got %v, want context.Canceled", err)
	}
	close(release)
	<-firstDone
}

func TestSetRecordsReorderedSkipsWrite(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("unexpected %s", r.Method)
		}
		io.WriteString(w, `{"code":0,"data":{"name":"example.com","records":[{"name":"www","type":"TXT","ttl":600,"value":"one"},{"name":"www","type":"TXT","ttl":600,"value":"two"}]}}`)
	}))
	defer server.Close()
	p := providerWithClientToken("secret", server)
	got, err := p.SetRecords(context.Background(), "example.com.", []libdns.Record{
		libdns.TXT{Name: "www", TTL: 600 * time.Second, Text: "two"},
		libdns.TXT{Name: "www", TTL: 600 * time.Second, Text: "one"},
	})
	if err != nil || len(got) != 2 {
		t.Fatalf("got %v, err %v", got, err)
	}
}

func TestConversionFailurePreventsWrites(t *testing.T) {
	var writes atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writes.Add(1)
		}
		io.WriteString(w, `{"data":{"name":"example.com","records":[{"name":"www","type":"A","ttl":600,"value":"invalid"}]}}`)
	}))
	defer server.Close()
	p := providerWithClientToken("secret", server)
	input := []libdns.Record{libdns.RR{Name: "www", Type: "A", TTL: 600 * time.Second, Data: "invalid"}}
	for _, op := range []func(context.Context, string, []libdns.Record) ([]libdns.Record, error){p.AppendRecords, p.SetRecords, p.DeleteRecords} {
		if _, err := op(t.Context(), "example.com", input); err == nil {
			t.Error("expected conversion error")
		}
	}
	if writes.Load() != 0 {
		t.Errorf("sent %d writes", writes.Load())
	}
}

func TestConcurrentSetRecords(t *testing.T) {
	// Each SetRecords must finish its read and write before the next read.
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := requests.Add(1)
		if n%2 == 1 {
			if r.Method != http.MethodGet {
				t.Errorf("request %d: expected GET, got %s", n, r.Method)
			}
			io.WriteString(w, `{"data":{"name":"example.com","records":[]}}`)
			return
		}
		if r.Method != http.MethodPut {
			t.Errorf("request %d: expected PUT, got %s", n, r.Method)
		}
		io.WriteString(w, `{"data":{}}`)
	}))
	defer server.Close()
	p := providerWithClientToken("secret", server)
	const workers = 8
	results := make(chan error, workers)
	for i := range workers {
		go func() {
			_, err := p.SetRecords(t.Context(), "example.com", []libdns.Record{libdns.TXT{Name: "test" + strconv.Itoa(i), Text: "value", TTL: 600 * time.Second}})
			results <- err
		}()
	}
	for range workers {
		if err := <-results; err != nil {
			t.Error(err)
		}
	}
	if requests.Load() != 2*workers {
		t.Errorf("got %d requests", requests.Load())
	}
}
