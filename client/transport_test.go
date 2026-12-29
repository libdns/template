package client

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestDefaultUserAgent(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.UserAgent(); got != "libdns_openprovider" {
			t.Errorf("%s: unexpected user agent %q", r.URL.Path, got)
		}
		if r.URL.Path == "/auth/login" {
			io.WriteString(w, `{"data":{"token":"test"}}`)
			return
		}
		io.WriteString(w, `{"data":{"name":"example.com"}}`)
	}))
	defer server.Close()

	c := NewClientWithCredentials("user", "password", "", server.URL)
	c.HTTPClient = server.Client()
	if _, err := c.GetZone(t.Context(), "example.com"); err != nil {
		t.Fatal(err)
	}
}

func TestClientRetriesTransientHTTPFailures(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) < 3 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}

		io.WriteString(w, `{"code":0,"data":{"name":"example.com","records":[]}}`)
	}))
	defer server.Close()

	if _, err := clientWithToken("secret", server).GetZone(context.Background(), "example.com"); err != nil {
		t.Fatal(err)
	}

	if calls.Load() != 3 {
		t.Fatalf("got %d requests, want 3", calls.Load())
	}
}

func TestClientRejectsNonHTTPSAPIURL(t *testing.T) {
	client := NewClient("secret", "http://api.example.test/v1")
	_, err := client.GetZone(context.Background(), "example.com")
	if err == nil || !strings.Contains(err.Error(), "absolute HTTPS URL") {
		t.Fatalf("got %v, want HTTPS URL validation error", err)
	}
}

func TestClientRejectsHTTPRedirectWithCustomPolicy(t *testing.T) {
	var plaintextRequests atomic.Int32
	plaintextServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		plaintextRequests.Add(1)
		io.WriteString(w, `{"code":0,"data":{"name":"example.com","records":[]}}`)
	}))
	defer plaintextServer.Close()

	secureServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plaintextServer.URL+"/dns/zones/example.com", http.StatusFound)
	}))
	defer secureServer.Close()

	client := clientWithToken("secret", secureServer)
	client.HTTPClient.CheckRedirect = func(*http.Request, []*http.Request) error { return nil }
	_, err := client.GetZone(context.Background(), "example.com")
	if err == nil || !strings.Contains(err.Error(), "refusing non-HTTPS redirect") {
		t.Fatalf("got %v, want HTTP redirect rejection", err)
	}
	if plaintextRequests.Load() != 0 {
		t.Fatalf("sent %d requests to the plaintext redirect target", plaintextRequests.Load())
	}
}

func TestRequestOptions(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.UserAgent() != "test-agent" {
			t.Errorf("unexpected agent %q", r.UserAgent())
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	c := clientWithToken("secret", server)
	c.UserAgent = "test-agent"
	c.MaxAttempts = 1
	if _, err := c.GetZone(context.Background(), "example.com"); err == nil || calls.Load() != 1 {
		t.Fatalf("calls=%d err=%v", calls.Load(), err)
	}
}

func TestMutationFailureDoesNotReplay(t *testing.T) {
	for _, status := range []int{0, 429, 503} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				io.Copy(io.Discard, r.Body)
				calls.Add(1)
				if status == 0 {
					panic(http.ErrAbortHandler)
				}
				w.WriteHeader(status)
			}))
			defer server.Close()
			c := clientWithToken("secret", server)
			err := c.UpdateRecords(t.Context(), "example.com", RecordUpdates{Add: []APIRecord{{Name: "www", Type: "TXT", TTL: 600, Value: "token"}}})
			if err == nil || calls.Load() != 1 {
				t.Fatalf("calls=%d err=%v", calls.Load(), err)
			}
		})
	}
}

func TestInvalidRequestOptions(t *testing.T) {
	for _, tc := range []struct {
		attempts, seconds int
		field             string
	}{{-1, 0, "max_attempts"}, {11, 0, "max_attempts"}, {0, -1, "timeout_seconds"}} {
		c := NewClient("token", "https://example.invalid")
		c.MaxAttempts, c.TimeoutSeconds = tc.attempts, tc.seconds
		if _, err := c.GetZone(t.Context(), "example.com"); err == nil || !strings.Contains(err.Error(), tc.field) {
			t.Fatalf("got %v, want %s error", err, tc.field)
		}
	}
}

func TestTimeoutOverride(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer server.Close()
	c := clientWithToken("secret", server)
	c.MaxAttempts = 1
	c.TimeoutSeconds = 1
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if _, err := c.GetZone(ctx, "example.com"); !errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
		t.Fatalf("request=%v parent=%v", err, ctx.Err())
	}
}
