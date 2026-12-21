package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// These tests call the Netsite API directly with net/http, without the
// provider, to check endpoints the provider does not use. They only read.

const apiBaseURL = "https://api.netsite.app"

// envelope is the JSON wrapper around every API response.
type envelope struct {
	Success bool            `json:"success"`
	Data    json.RawMessage `json:"data"`
	Error   *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// record holds the fields of a DNS record these tests look at.
type record struct {
	ID         string `json:"id"`
	Host       string `json:"host"`
	Type       string `json:"type"`
	Value      string `json:"value"`
	TTLSeconds int    `json:"ttl_seconds"`
}

// apiGet sends GET apiBaseURL+path and returns the HTTP status and the
// decoded envelope. path is sent exactly as given, without any escaping.
func apiGet(t *testing.T, ctx context.Context, token, path string) (int, envelope) {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiBaseURL+path, nil)
	if err != nil {
		t.Fatalf("building request for %s: %v", path, err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("GET %s: reading body: %v", path, err)
	}
	var env envelope
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatalf("GET %s: HTTP %d, body is not JSON: %s", path, resp.StatusCode, body)
	}
	return resp.StatusCode, env
}

// TestGetRecordByID reads the zone, takes the first record's id, and reads
// that record from GET /v1/domains/{domain}/dns/records/{record_id}.
// Read-only: works with any key, and uses no write requests.
func TestGetRecordByID(t *testing.T) {
	p, zone := setup(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	domain := strings.TrimSuffix(zone, ".")

	// 1. Read the zone to find a record id.
	status, env := apiGet(t, ctx, p.APIToken, "/v1/domains/"+domain+"/dns")
	if status != http.StatusOK || !env.Success {
		t.Fatalf("GET zone: HTTP %d, error %+v", status, env.Error)
	}
	var z struct {
		Records []record `json:"records"`
	}
	if err := json.Unmarshal(env.Data, &z); err != nil {
		t.Fatalf("decoding zone: %v", err)
	}
	if len(z.Records) == 0 {
		t.Skipf("zone %s has no records to read", domain)
	}
	want := z.Records[0]
	t.Logf("using record %s: %s %s %q", want.ID, want.Host, want.Type, want.Value)

	// 2. Read that record by id. The id goes in the path as it is, colon
	// included ("db:123456").
	path := "/v1/domains/" + domain + "/dns/records/" + want.ID
	status, env = apiGet(t, ctx, p.APIToken, path)
	if status != http.StatusOK || !env.Success {
		t.Fatalf("GET %s: HTTP %d, error %+v", path, status, env.Error)
	}
	var got record
	if err := json.Unmarshal(env.Data, &got); err != nil {
		t.Fatalf("decoding record: %v", err)
	}
	if got.ID != want.ID || got.Host != want.Host || got.Type != want.Type || got.Value != want.Value {
		t.Errorf("record by id:\n got  %+v\n want %+v", got, want)
	}

	// 3. The same request with the colon percent-escaped ("db%3A123456"),
	// as some HTTP clients send it. The API documents that it accepts one
	// spelling per path only, so this is expected to fail with 404.
	escaped := "/v1/domains/" + domain + "/dns/records/" + strings.ReplaceAll(want.ID, ":", "%3A")
	status, env = apiGet(t, ctx, p.APIToken, escaped)
	code := ""
	if env.Error != nil {
		code = env.Error.Code
	}
	t.Logf("GET %s: HTTP %d %s", escaped, status, code)
	if status != http.StatusNotFound {
		t.Errorf("escaped id: got HTTP %d, expected 404 (has the API changed?)", status)
	}
}
