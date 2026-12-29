package client

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func clientWithToken(token string, server *httptest.Server) *Client {
	client := NewClient(token, server.URL)
	client.HTTPClient = server.Client()
	return client
}

func TestClientRejectsRecordTTLBelowOpenproviderMinimum(t *testing.T) {
	client := NewClient("secret", "http://invalid.example")
	err := client.UpdateRecords(context.Background(), "example.com.", RecordUpdates{
		Add: []APIRecord{{Name: "www.example.com", TTL: minimumRecordTTL - 1, Type: "A", Value: "192.0.2.1"}},
	})
	if err == nil || !strings.Contains(err.Error(), "minimum TTL of 600 seconds") {
		t.Fatalf("got %v, want minimum TTL validation error", err)
	}
}

func TestClientListZonesPaginates(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Query().Get("limit") != "500" {
			t.Fatalf("unexpected limit: %s", r.URL.Query().Get("limit"))
		}

		if r.URL.Query().Get("offset") == "0" {
			results := make([]Zone, 500)
			results[0].Name = "first.example"
			if err := json.NewEncoder(w).Encode(apiResponse[zoneListData]{Data: zoneListData{Total: 501, Results: results}}); err != nil {
				t.Fatal(err)
			}
			return
		}

		io.WriteString(w, `{"code":0,"data":{"total":501,"results":[{"name":"last.example"}]}}`)
	}))
	defer server.Close()

	zones, err := clientWithToken("secret", server).ListZones(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	if calls.Load() != 2 || len(zones) != 501 || zones[500].Name != "last.example" {
		t.Fatalf("unexpected zones: %#v (calls=%d)", zones, calls.Load())
	}
}

func TestClientReturnsAPIError(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"code":123,"desc":"zone not found"}`)
	}))
	defer server.Close()

	_, err := clientWithToken("secret", server).GetZone(context.Background(), "example.com")
	if err == nil || !strings.Contains(err.Error(), "zone not found") {
		t.Fatalf("got %v, want API error", err)
	}
}

func TestServerLimitedPages(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("offset") {
		case "0":
			io.WriteString(w, `{"data":{"total":3,"results":[{"name":"one"},{"name":"two"}]}}`)
		case "2":
			io.WriteString(w, `{"data":{"total":3,"results":[{"name":"three"}]}}`)
		default:
			t.Error("unexpected offset")
			io.WriteString(w, `{"data":{}}`)
		}
	}))
	defer server.Close()
	zones, err := clientWithToken("secret", server).ListZones(t.Context())
	if err != nil || len(zones) != 3 || zones[2].Name != "three" {
		t.Fatalf("zones=%v err=%v", zones, err)
	}
}
