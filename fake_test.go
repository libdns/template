package muumuu

import (
	"encoding/json"
	"fmt"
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

const (
	testToken    = "pat-super-secret-token"
	testZone     = "example.com"
	testDomainID = "MU00000001"
)

// fakeAPI is a simple mock of the Muumuu Domain API v2. It reproduces the
// behavior confirmed against the real API: fqdn values with a trailing dot,
// hostnames without one, a fixed TTL of 3600, and a 409 for a POST of an
// identical name, type and value.
type fakeAPI struct {
	srv *httptest.Server

	mu      sync.Mutex
	records []dnsRecord
	nextID  int64
	log     []string // Log of requests as "METHOD path".
	bodies  []string // Log of POST bodies.

	// hook is called at the start of every request. If it returns true, the request counts as handled.
	hook func(w http.ResponseWriter, r *http.Request) bool

	// postDelay is how long a POST takes. It is used to verify serialization.
	postDelay   time.Duration
	inflight    atomic.Int32
	maxInflight atomic.Int32
}

func newFakeAPI(t *testing.T) *fakeAPI {
	t.Helper()
	f := &fakeAPI{nextID: 1000}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

// newProvider returns a Provider that talks to the mock.
func (f *fakeAPI) newProvider() *Provider {
	return &Provider{APIToken: testToken, baseURL: f.srv.URL, retryBackoff: time.Millisecond}
}

// add adds a record directly. Pass value in the form the API returns (hostnames without a trailing dot).
func (f *fakeAPI) add(name, typ, value string, priority *int) int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.addLocked(name, typ, value, priority)
}

func (f *fakeAPI) addLocked(name, typ, value string, priority *int) int64 {
	f.nextID++
	f.records = append(f.records, dnsRecord{
		ID: f.nextID, FQDN: ensureDot(name), Type: typ, Value: value, TTL: 3600, Priority: priority,
	})
	return f.nextID
}

func (f *fakeAPI) snapshot() []dnsRecord {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]dnsRecord(nil), f.records...)
}

// requests returns how many logged requests start with prefix.
func (f *fakeAPI) requests(prefix string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, l := range f.log {
		if strings.HasPrefix(l, prefix) {
			n++
		}
	}
	return n
}

func (f *fakeAPI) logs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.log...)
}

func (f *fakeAPI) bodyList() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.bodies...)
}

func (f *fakeAPI) totalRequests() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.log)
}

func ensureDot(s string) string {
	if strings.HasSuffix(s, ".") {
		return s
	}
	return s + "."
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{"error": map[string]string{"code": code, "message": msg}})
}

func (f *fakeAPI) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.log = append(f.log, r.Method+" "+r.URL.Path)
	hook := f.hook
	f.mu.Unlock()

	if r.Header.Get("Authorization") != "Bearer "+testToken {
		writeErr(w, http.StatusUnauthorized, "unauthorized", "invalid token")
		return
	}
	if hook != nil && hook(w, r) {
		return
	}

	path := strings.TrimPrefix(r.URL.Path, "/me/domains")
	switch {
	case path == "" && r.Method == http.MethodGet:
		f.listDomains(w, r)
	case path == "/"+testDomainID+"/dns-records":
		switch r.Method {
		case http.MethodGet:
			f.listRecords(w, r)
		case http.MethodPost:
			f.createRecord(w, r)
		default:
			writeErr(w, http.StatusMethodNotAllowed, "method_not_allowed", "x")
		}
	case strings.HasPrefix(path, "/"+testDomainID+"/dns-records/"):
		id, err := strconv.ParseInt(strings.TrimPrefix(path, "/"+testDomainID+"/dns-records/"), 10, 64)
		if err != nil {
			writeErr(w, http.StatusNotFound, "not_found", "bad id")
			return
		}
		switch r.Method {
		case http.MethodDelete:
			f.deleteRecord(w, id)
		case http.MethodPatch:
			f.patchRecord(w, r, id)
		default:
			writeErr(w, http.StatusMethodNotAllowed, "method_not_allowed", "x")
		}
	default:
		writeErr(w, http.StatusNotFound, "not_found", "no such route")
	}
}

func pageParams(r *http.Request) (page, size int) {
	page, size = 1, 20
	if v, err := strconv.Atoi(r.URL.Query().Get("page")); err == nil && v > 0 {
		page = v
	}
	if v, err := strconv.Atoi(r.URL.Query().Get("page-size")); err == nil && v > 0 {
		size = v
	}
	return
}

func pageRange(page, size, n int) (int, int) {
	lo := (page - 1) * size
	if lo > n {
		lo = n
	}
	hi := lo + size
	if hi > n {
		hi = n
	}
	return lo, hi
}

func (f *fakeAPI) listDomains(w http.ResponseWriter, r *http.Request) {
	all := []map[string]string{
		{"id": testDomainID, "fqdn": testZone, "state": "active"},
		{"id": "MU00000002", "fqdn": "example.net", "state": "active"},
	}
	if q := r.URL.Query().Get("fqdn"); q != "" {
		var filtered []map[string]string
		for _, d := range all {
			if d["fqdn"] == strings.TrimSuffix(strings.ToLower(q), ".") {
				filtered = append(filtered, d)
			}
		}
		all = filtered
	}
	page, size := pageParams(r)
	lo, hi := pageRange(page, size, len(all))
	data := all[lo:hi]
	if data == nil {
		data = []map[string]string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"data": data,
		"meta": map[string]int{"total": len(all), "page": page, "page-size": size},
	})
}

func (f *fakeAPI) listRecords(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	all := append([]dnsRecord(nil), f.records...)
	f.mu.Unlock()
	page, size := pageParams(r)
	lo, hi := pageRange(page, size, len(all))
	data := all[lo:hi]
	if data == nil {
		data = []dnsRecord{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"data": data,
		"meta": map[string]int{"total": len(all), "page": page, "page-size": size},
	})
}

func (f *fakeAPI) createRecord(w http.ResponseWriter, r *http.Request) {
	n := f.inflight.Add(1)
	defer f.inflight.Add(-1)
	for {
		m := f.maxInflight.Load()
		if n <= m || f.maxInflight.CompareAndSwap(m, n) {
			break
		}
	}
	if f.postDelay > 0 {
		time.Sleep(f.postDelay)
	}

	raw, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.bodies = append(f.bodies, string(raw))
	f.mu.Unlock()

	var in struct {
		FQDN     string `json:"fqdn"`
		Type     string `json:"type"`
		Value    string `json:"value"`
		Priority *int   `json:"priority"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "validation_error", "bad json")
		return
	}
	// The real API returns hostnames without a trailing dot.
	value := in.Value
	switch in.Type {
	case "CNAME", "NS", "MX", "ALIAS":
		value = strings.TrimSuffix(value, ".")
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	for _, e := range f.records {
		if strings.EqualFold(e.FQDN, ensureDot(in.FQDN)) && e.Type == in.Type && e.Value == value {
			writeErr(w, http.StatusConflict, "conflict", "record already exists")
			return
		}
	}
	id := f.addLocked(in.FQDN, in.Type, value, in.Priority)
	rec := f.records[len(f.records)-1]
	rec.ID = id
	writeJSON(w, http.StatusCreated, map[string]any{"data": rec})
}

func (f *fakeAPI) deleteRecord(w http.ResponseWriter, id int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, e := range f.records {
		if e.ID == id {
			f.records = append(f.records[:i], f.records[i+1:]...)
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}
	writeErr(w, http.StatusNotFound, "not_found", "record not found")
}

func (f *fakeAPI) patchRecord(w http.ResponseWriter, r *http.Request, id int64) {
	var in struct {
		Value    *string `json:"value"`
		Priority *int    `json:"priority"`
	}
	_ = json.NewDecoder(r.Body).Decode(&in)
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.records {
		if f.records[i].ID == id {
			if in.Value != nil {
				v := *in.Value
				switch f.records[i].Type {
				case "CNAME", "NS", "MX", "ALIAS":
					v = strings.TrimSuffix(v, ".")
				}
				f.records[i].Value = v
			}
			if in.Priority != nil {
				f.records[i].Priority = in.Priority
			}
			writeJSON(w, http.StatusOK, map[string]any{"data": f.records[i]})
			return
		}
	}
	writeErr(w, http.StatusNotFound, "not_found", "record not found")
}

func intp(v int) *int { return &v }

func mustf(t *testing.T, err error, format string, args ...any) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", fmt.Sprintf(format, args...), err)
	}
}
