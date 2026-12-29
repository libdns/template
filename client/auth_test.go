package client

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestClientAuthenticationIsConcurrentSafe(t *testing.T) {
	var loginCalls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/auth/login" {
			loginCalls.Add(1)
			io.WriteString(w, `{"code":0,"data":{"token":"concurrent-token"}}`)
			return
		}

		if r.Header.Get("Authorization") != "Bearer concurrent-token" {
			t.Errorf("missing bearer token")
		}

		io.WriteString(w, `{"code":0,"data":{"name":"example.com","records":[]}}`)
	}))

	t.Cleanup(server.Close)

	client := NewClientWithCredentials("user", "pass", "0.0.0.0", server.URL)
	client.HTTPClient = server.Client()
	errCh := make(chan error, 8)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			_, err := client.GetZone(t.Context(), "example.com")
			errCh <- err
		})
	}
	wg.Wait()
	close(errCh)

	for err := range errCh {
		if err != nil {
			t.Fatal(err)
		}
	}

	if loginCalls.Load() != 1 {
		t.Fatalf("got %d login calls, want 1", loginCalls.Load())
	}
}

func TestClientRefreshesCredentialTokenBeforeExpiry(t *testing.T) {
	var loginCalls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/auth/login" {
			n := loginCalls.Add(1)
			_, _ = io.WriteString(w, `{"code":0,"data":{"token":"token-`+strconv.Itoa(int(n))+`"}}`)
			return
		}
		if r.Header.Get("Authorization") != "Bearer token-"+strconv.Itoa(int(loginCalls.Load())) {
			t.Errorf("unexpected authorization header: %q", r.Header.Get("Authorization"))
		}
		_, _ = io.WriteString(w, `{"code":0,"data":{"name":"example.com","records":[]}}`)
	}))
	defer server.Close()

	client := NewClientWithCredentials("user", "pass", "0.0.0.0", server.URL)
	client.HTTPClient = server.Client()
	if _, err := client.GetZone(context.Background(), "example.com"); err != nil {
		t.Fatal(err)
	}

	client.authMu.Lock()
	client.tokenRefreshAt = time.Now().Add(-time.Second)
	client.authMu.Unlock()
	if _, err := client.GetZone(context.Background(), "example.com"); err != nil {
		t.Fatal(err)
	}
	if loginCalls.Load() != 2 {
		t.Fatalf("got %d logins, want 2", loginCalls.Load())
	}
}

func TestClientReauthenticatesAfterUnauthorizedAndReplaysBody(t *testing.T) {
	var loginCalls atomic.Int32
	var apiCalls atomic.Int32
	var requestBodies []string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/auth/login" {
			n := loginCalls.Add(1)
			_, _ = io.WriteString(w, `{"code":0,"data":{"token":"token-`+strconv.Itoa(int(n))+`"}}`)
			return
		}

		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request body: %v", err)
		}
		requestBodies = append(requestBodies, string(body))
		if apiCalls.Add(1) == 1 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Header.Get("Authorization") != "Bearer token-2" {
			t.Errorf("unexpected authorization header: %q", r.Header.Get("Authorization"))
		}
		_, _ = io.WriteString(w, `{"code":0,"data":{}}`)
	}))
	defer server.Close()

	client := NewClientWithCredentials("user", "pass", "0.0.0.0", server.URL)
	client.HTTPClient = server.Client()
	updates := RecordUpdates{Add: []APIRecord{{Name: "www", TTL: minimumRecordTTL, Type: "A", Value: "192.0.2.1"}}}
	if err := client.UpdateRecords(context.Background(), "example.com", updates); err != nil {
		t.Fatal(err)
	}
	if loginCalls.Load() != 2 || apiCalls.Load() != 2 {
		t.Fatalf("got %d logins and %d API requests, want 2 each", loginCalls.Load(), apiCalls.Load())
	}
	if len(requestBodies) != 2 || requestBodies[0] != requestBodies[1] {
		t.Fatalf("request body was not replayed identically: %#v", requestBodies)
	}
}

func TestClientLimitsUnauthorizedRetries(t *testing.T) {
	var loginCalls atomic.Int32
	var apiCalls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/auth/login" {
			loginCalls.Add(1)
			_, _ = io.WriteString(w, `{"code":0,"data":{"token":"rejected-token"}}`)
			return
		}
		apiCalls.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()

	client := NewClientWithCredentials("user", "pass", "0.0.0.0", server.URL)
	client.HTTPClient = server.Client()
	_, err := client.GetZone(context.Background(), "example.com")
	if err == nil || !strings.Contains(err.Error(), "HTTP 401") {
		t.Fatalf("got %v, want HTTP 401 error", err)
	}
	wantAttempts := int32(maxAuthenticationRetries + 1)
	if apiCalls.Load() != wantAttempts || loginCalls.Load() != wantAttempts {
		t.Fatalf("got %d API requests and %d logins, want %d each", apiCalls.Load(), loginCalls.Load(), wantAttempts)
	}
}

func TestClientDoesNotReauthenticateForOtherAuthenticationFailures(t *testing.T) {
	t.Run("external token", func(t *testing.T) {
		var apiCalls atomic.Int32
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			apiCalls.Add(1)
			w.WriteHeader(http.StatusUnauthorized)
		}))
		defer server.Close()

		_, err := clientWithToken("external-token", server).GetZone(context.Background(), "example.com")
		if err == nil || apiCalls.Load() != 1 {
			t.Fatalf("got err %v after %d requests, want one unauthorized request", err, apiCalls.Load())
		}
	})

	t.Run("forbidden", func(t *testing.T) {
		var loginCalls atomic.Int32
		var apiCalls atomic.Int32
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/auth/login" {
				loginCalls.Add(1)
				_, _ = io.WriteString(w, `{"code":0,"data":{"token":"token"}}`)
				return
			}
			apiCalls.Add(1)
			w.WriteHeader(http.StatusForbidden)
		}))
		defer server.Close()

		client := NewClientWithCredentials("user", "pass", "0.0.0.0", server.URL)
		client.HTTPClient = server.Client()
		if _, err := client.GetZone(context.Background(), "example.com"); err == nil {
			t.Fatal("expected forbidden response")
		}
		if loginCalls.Load() != 1 || apiCalls.Load() != 1 {
			t.Fatalf("got %d logins and %d API requests, want one each", loginCalls.Load(), apiCalls.Load())
		}
	})

	t.Run("login failure", func(t *testing.T) {
		var loginCalls atomic.Int32
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			loginCalls.Add(1)
			w.WriteHeader(http.StatusUnauthorized)
		}))
		defer server.Close()

		client := NewClientWithCredentials("user", "pass", "0.0.0.0", server.URL)
		client.HTTPClient = server.Client()
		if _, err := client.GetZone(context.Background(), "example.com"); err == nil {
			t.Fatal("expected login failure")
		}
		if loginCalls.Load() != 1 {
			t.Fatalf("got %d login attempts, want 1", loginCalls.Load())
		}
	})
}
