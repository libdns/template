package netsite

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// fakeAPI is an in-memory imitation of the Netsite API, for unit tests. It
// copies the behaviour the provider depends on:
//
//   - the {success, data, error, meta} envelope and error format
//   - record ids that change whenever a record set (host + type) is written
//   - batches: create skips identical records, deletes address ids as they
//     were before the batch, expected_serial is checked
//   - one TTL per record set
//
// It is not a full implementation: no validation of values, no URL records,
// no update or delete_rrset.
type fakeAPI struct {
	mu      sync.Mutex
	token   string
	zones   map[string]*fakeZone
	nextID  int
	batches int // number of batch requests received

	// beforeBatch, if set, runs before a batch is checked and applied.
	beforeBatch func(z *fakeZone)

	// rateLimitNext makes the next request answer 429 once.
	rateLimitNext bool

	// userAgent is the User-Agent header of the last request.
	userAgent string
}

type fakeZone struct {
	serial  int64
	records []apiRecord

	// noSerial makes the zone answer "serial": null, as the API does for a
	// zone without a readable SOA record.
	noSerial bool
	// sentSerial records whether the last batch carried expected_serial.
	sentSerial bool
}

func newFakeAPI(t *testing.T, token string) (*fakeAPI, *httptest.Server) {
	t.Helper()
	f := &fakeAPI{token: token, zones: map[string]*fakeZone{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, srv
}

// addZone adds a zone with the given records; ids are assigned.
func (f *fakeAPI) addZone(domain string, records ...apiRecord) {
	z := &fakeZone{serial: 1}
	for _, r := range records {
		r.ID = f.newID()
		z.records = append(z.records, r)
	}
	f.zones[domain] = z
}

func (f *fakeAPI) newID() string {
	f.nextID++
	return fmt.Sprintf("db:%d", f.nextID)
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.userAgent = r.Header.Get("User-Agent")

	if f.rateLimitNext {
		f.rateLimitNext = false
		w.Header().Set("Retry-After", "1")
		writeErr(w, http.StatusTooManyRequests, "RATE_LIMIT_EXCEEDED", nil)
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+f.token {
		writeErr(w, http.StatusUnauthorized, "INVALID_API_KEY", nil)
		return
	}

	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/domains/"), "/")
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/v1/domains/dns/zones":
		zones := []apiZone{}
		for d := range f.zones {
			zones = append(zones, apiZone{Domain: d})
		}
		writeData(w, http.StatusOK, zones)

	case r.Method == http.MethodGet && len(parts) == 2 && parts[1] == "dns":
		z, ok := f.zones[parts[0]]
		if !ok {
			writeErr(w, http.StatusNotFound, "DOMAIN_NOT_FOUND", nil)
			return
		}
		detail := apiZoneDetail{Domain: parts[0], Records: z.records}
		if !z.noSerial {
			detail.Serial = &z.serial
		}
		writeData(w, http.StatusOK, detail)

	case r.Method == http.MethodPost && len(parts) == 4 && parts[1] == "dns" && parts[3] == "batch":
		f.batches++
		z, ok := f.zones[parts[0]]
		if !ok {
			writeErr(w, http.StatusNotFound, "DOMAIN_NOT_FOUND", nil)
			return
		}
		var req apiBatchRequest
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields() // like the real API
		if err := dec.Decode(&req); err != nil {
			writeErr(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", nil)
			return
		}
		if f.beforeBatch != nil {
			f.beforeBatch(z)
		}
		z.sentSerial = req.ExpectedSerial != nil
		if req.ExpectedSerial != nil && *req.ExpectedSerial != z.serial {
			writeErr(w, http.StatusConflict, "DNS_ZONE_CHANGED", nil)
			return
		}
		f.applyBatch(w, z, req.Operations)

	default:
		writeErr(w, http.StatusNotFound, "ENDPOINT_NOT_FOUND", nil)
	}
}

func (f *fakeAPI) applyBatch(w http.ResponseWriter, z *fakeZone, ops []apiBatchOp) {
	before := map[string]apiRecord{} // ids as they were before the batch
	for _, r := range z.records {
		before[r.ID] = r
	}

	outcomes := make([]apiBatchOutcome, len(ops))
	changed := false
	for i, op := range ops {
		o := &outcomes[i]
		o.Action = op.Action
		switch op.Action {
		case "delete":
			rec, ok := before[op.ID]
			idx := z.find(rec)
			if !ok || idx < 0 {
				o.Outcome = "failed"
				o.Error = &apiError{Code: "DNS_RECORD_NOT_FOUND", Message: "no such record"}
				continue
			}
			z.records = append(z.records[:idx], z.records[idx+1:]...)
			z.rotateIDs(f, rec.Host, rec.Type)
			o.Outcome, o.ID, o.Host, o.Type = "applied", &op.ID, &rec.Host, &rec.Type
			changed = true

		case "create":
			rec := apiRecord{Host: op.Host, Type: op.Type, Value: op.Value, Priority: op.Priority, TTLSeconds: op.TTLSeconds}
			o.Host, o.Type = &rec.Host, &rec.Type
			if z.cnameClash(rec) {
				o.Outcome = "failed"
				o.Error = &apiError{Code: "DNS_RECORD_CONFLICT", Message: "CNAME clash"}
				continue
			}
			setTTL := z.setTTL(rec.Host, rec.Type)
			if rec.TTLSeconds == 0 {
				rec.TTLSeconds = setTTL
				if rec.TTLSeconds == 0 {
					rec.TTLSeconds = 3600
				}
			}
			if idx := z.find(rec); idx >= 0 {
				if setTTL == rec.TTLSeconds {
					o.Outcome, o.SkipReason, o.ID = "skipped", "already_exists", &z.records[idx].ID
					continue
				}
			} else {
				z.records = append(z.records, rec)
			}
			for j := range z.records { // the TTL belongs to the record set
				if z.records[j].Host == rec.Host && z.records[j].Type == rec.Type {
					z.records[j].TTLSeconds = rec.TTLSeconds
				}
			}
			z.rotateIDs(f, rec.Host, rec.Type)
			o.Outcome = "applied"
			changed = true

		default:
			o.Outcome = "failed"
			o.Error = &apiError{Code: "VALIDATION_FAILED", Message: "unsupported action in fake"}
		}
	}
	if changed {
		z.serial++
	}

	// Like the real API: 200 when nothing failed, 207 when some rows took
	// effect and some failed, and an error carrying the rows in
	// error.outcomes when none took effect.
	var failed *apiError
	tookEffect := false
	for _, o := range outcomes {
		if o.Outcome == "failed" && failed == nil {
			failed = o.Error
		}
		tookEffect = tookEffect || o.Outcome == "applied" || o.Outcome == "skipped"
	}
	switch {
	case failed == nil:
		writeData(w, http.StatusOK, apiBatchResult{Outcomes: outcomes})
	case tookEffect:
		writeData(w, http.StatusMultiStatus, apiBatchResult{Outcomes: outcomes})
	default:
		status := http.StatusConflict
		if failed.Code == "DNS_RECORD_NOT_FOUND" {
			status = http.StatusNotFound
		}
		writeErr(w, status, failed.Code, outcomes)
	}
}

// cnameClash reports whether creating rec would put a CNAME next to other
// records at the same host, which DNS does not allow.
func (z *fakeZone) cnameClash(rec apiRecord) bool {
	for _, r := range z.records {
		if r.Host == rec.Host && r.Type != rec.Type && (r.Type == "CNAME" || rec.Type == "CNAME") {
			return true
		}
	}
	return false
}

// find returns the index of the record with the same host, type, value and
// priority, or -1.
func (z *fakeZone) find(rec apiRecord) int {
	for i, r := range z.records {
		if r.Host == rec.Host && r.Type == rec.Type && r.Value == rec.Value && deref(r.Priority) == deref(rec.Priority) {
			return i
		}
	}
	return -1
}

func (z *fakeZone) setTTL(host, typ string) int {
	for _, r := range z.records {
		if r.Host == host && r.Type == typ {
			return r.TTLSeconds
		}
	}
	return 0
}

// rotateIDs gives every record of a record set a new id, as the real API does.
func (z *fakeZone) rotateIDs(f *fakeAPI, host, typ string) {
	for i := range z.records {
		if z.records[i].Host == host && z.records[i].Type == typ {
			z.records[i].ID = f.newID()
		}
	}
}

func writeData(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]any{
		"success": true,
		"data":    data,
		"meta":    map[string]string{"request_id": "req_fake"},
	})
}

func writeErr(w http.ResponseWriter, status int, code string, outcomes []apiBatchOutcome) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]any{
		"success": false,
		"error":   apiError{Code: code, Message: strings.ToLower(code), Outcomes: outcomes},
		"meta":    map[string]string{"request_id": "req_fake"},
	})
}
