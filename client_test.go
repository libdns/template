package muumuu

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// newTestClient returns a client that talks to srv without waiting between retries.
func newTestClient(t *testing.T, srv *httptest.Server) *client {
	t.Helper()
	c, err := newClient(testToken, srv.URL+"/", &retryClient{base: srv.Client(), backoff: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestClientRequestShape(t *testing.T) {
	var got struct {
		method, path, rawQuery, auth, agent, accept, ctype, body string
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got.method, got.path, got.rawQuery = r.Method, r.URL.EscapedPath(), r.URL.RawQuery
		got.auth, got.agent = r.Header.Get("Authorization"), r.Header.Get("User-Agent")
		got.accept, got.ctype, got.body = r.Header.Get("Accept"), r.Header.Get("Content-Type"), string(b)
		writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"id": 7, "fqdn": "a.example.com.", "type": "MX", "value": "mx.example.com", "ttl": 3600, "priority": 20}})
	}))
	defer srv.Close()
	c := newTestClient(t, srv)

	pri := 20
	rec, err := c.updateDNSRecord(context.Background(), "MU/1 2", 7, updateRecordInput{Priority: &pri})
	if err != nil {
		t.Fatal(err)
	}
	if rec.ID != 7 || rec.Priority == nil || *rec.Priority != 20 {
		t.Errorf("unexpected record: %+v", rec)
	}
	if got.method != http.MethodPatch || got.path != "/me/domains/MU%2F1%202/dns-records/7" {
		t.Errorf("unexpected request line: %s %s", got.method, got.path)
	}
	if got.auth != "Bearer "+testToken || got.agent != userAgent || got.accept != "application/json" || got.ctype != "application/json" {
		t.Errorf("unexpected headers: %+v", got)
	}
	if got.body != `{"priority":20}`+"\n" {
		t.Errorf("unexpected body: %q", got.body)
	}
}

func TestClientQuery(t *testing.T) {
	var rawQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawQuery = r.URL.RawQuery
		writeJSON(w, http.StatusOK, map[string]any{"data": []any{}})
	}))
	defer srv.Close()
	c := newTestClient(t, srv)

	if _, _, err := c.getDomains(context.Background(), "example.com", 0, 0); err != nil {
		t.Fatal(err)
	}
	if rawQuery != "fqdn=example.com" {
		t.Errorf("unexpected query: %q", rawQuery)
	}
	_, meta, err := c.getDomains(context.Background(), "", 2, 100)
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := url.ParseQuery(rawQuery); v.Get("page") != "2" || v.Get("page-size") != "100" || v.Has("fqdn") {
		t.Errorf("unexpected query: %q", rawQuery)
	}
	if meta != (pageMeta{}) {
		t.Errorf("a response without meta must give the zero value, got %+v", meta)
	}
}

func TestClientErrorBodies(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
		code   string
		msg    string
	}{
		{"json error", http.StatusConflict, `{"error":{"code":"conflict","message":"exists","details":[{"field":"value","message":"dup"}]}}`, "conflict", "exists"},
		{"plain text", http.StatusBadGateway, "  upstream down\n", "", "upstream down"},
		{"empty body", http.StatusNotFound, "", "", "Not Found"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tt.status)
				_, _ = io.WriteString(w, tt.body)
			}))
			defer srv.Close()
			c := newTestClient(t, srv)

			err := c.deleteDNSRecord(context.Background(), "MU1", 1)
			var re *responseError
			if !errors.As(err, &re) {
				t.Fatalf("want *responseError, got %v", err)
			}
			if re.StatusCode != tt.status || re.Code != tt.code || re.Message != tt.msg {
				t.Errorf("unexpected error: %+v", re)
			}
		})
	}
}

func TestNewClientInvalidBaseURL(t *testing.T) {
	if _, err := newClient(testToken, "http://[::1", nil); err == nil {
		t.Error("an invalid base URL must be an error")
	}
}

func TestResponseErrorRedactsToken(t *testing.T) {
	body := `{"error":{"code":"bad_` + testToken + `","message":"echo ` + testToken + `","details":[{"field":"` + testToken + `","message":"x ` + testToken + `"}]}}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, body)
	}))
	defer srv.Close()
	c := newTestClient(t, srv)

	err := c.deleteDNSRecord(context.Background(), "MU1", 1)
	for e := err; e != nil; e = errors.Unwrap(e) {
		if strings.Contains(e.Error(), testToken) {
			t.Errorf("error text contains the token: %q", e.Error())
		}
	}
	var re *responseError
	if !errors.As(err, &re) || strings.Contains(re.Message+re.Code+re.Details[0].Field+re.Details[0].Message, testToken) {
		t.Errorf("fields contain the token: %+v", re)
	}

	// A plain-text body is redacted as well.
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, "token "+testToken)
	}))
	defer srv2.Close()
	if err := newTestClient(t, srv2).deleteDNSRecord(context.Background(), "MU1", 1); strings.Contains(err.Error(), testToken) {
		t.Errorf("plain-text error contains the token: %q", err.Error())
	}
}

func TestResponseErrorEmptyMessageUsesStatusText(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusConflict)
		_, _ = io.WriteString(w, `{"error":{"code":"conflict"}}`)
	}))
	defer srv.Close()
	err := newTestClient(t, srv).deleteDNSRecord(context.Background(), "MU1", 1)
	var re *responseError
	if !errors.As(err, &re) || re.Code != "conflict" || re.Message != "Conflict" {
		t.Errorf("unexpected error: %+v", re)
	}
}

func TestResponseErrorBodyIsLimited(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, strings.Repeat("x", 3<<20))
	}))
	defer srv.Close()
	err := newTestClient(t, srv).deleteDNSRecord(context.Background(), "MU1", 1)
	var re *responseError
	if !errors.As(err, &re) || len(re.Message) != maxErrorBody {
		t.Errorf("want a message of %d bytes, got %d", maxErrorBody, len(re.Message))
	}
}
