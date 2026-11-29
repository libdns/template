package noderings

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const recordsPageSize = 100

// Retries for connection errors, HTTP 429 and 5xx, with these waits between attempts.
var retryWaits = []time.Duration{250 * time.Millisecond, 750 * time.Millisecond, 1500 * time.Millisecond}

type client struct {
	baseURL        string
	token          string
	organizationID string
	http           *http.Client
}

type zone struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// recordSet is one NodeRings record set: every record with one name and type.
// RData holds values in zone file syntax (TXT values are quoted).
type recordSet struct {
	Name  string   `json:"name"`
	Type  string   `json:"type"`
	TTL   int      `json:"ttl"`
	RData []string `json:"rdata"`
}

// UnmarshalJSON accepts the TTL as a number or a string; the API encodes
// 64-bit integers as strings.
func (s *recordSet) UnmarshalJSON(b []byte) error {
	var raw struct {
		Name  string      `json:"name"`
		Type  string      `json:"type"`
		TTL   json.Number `json:"ttl"`
		RData []string    `json:"rdata"`
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(&raw); err != nil {
		return err
	}
	ttl := 0
	if raw.TTL != "" {
		n, err := strconv.Atoi(raw.TTL.String())
		if err != nil {
			return fmt.Errorf("noderings: invalid ttl %q", raw.TTL)
		}
		ttl = n
	}
	*s = recordSet{Name: raw.Name, Type: strings.ToUpper(raw.Type), TTL: ttl, RData: raw.RData}
	return nil
}

func (s recordSet) contains(data string) bool {
	for _, d := range s.RData {
		if sameRData(s.Type, d, data) {
			return true
		}
	}
	return false
}

func (c *client) listZones(ctx context.Context) ([]zone, error) {
	q := url.Values{"page": {"0"}, "pageSize": {"-1"}}
	var resp struct {
		Zones []zone `json:"zones"`
	}
	if err := c.do(ctx, http.MethodGet, "/v1/dns/zones", q, nil, &resp); err != nil {
		return nil, err
	}
	return resp.Zones, nil
}

// listRecordSets returns the record sets of a zone. An empty name or type
// matches all; a non-empty name matches exactly.
func (c *client) listRecordSets(ctx context.Context, zoneID, name, typ string) ([]recordSet, error) {
	var out []recordSet
	for page := 0; ; page++ {
		q := url.Values{"page": {strconv.Itoa(page)}, "pageSize": {strconv.Itoa(recordsPageSize)}}
		if name != "" {
			q.Set("name", name)
		}
		if typ != "" {
			q.Set("type", typ)
		}
		var resp struct {
			Records    []recordSet `json:"records"`
			TotalCount json.Number `json:"totalCount"`
		}
		if err := c.do(ctx, http.MethodGet, "/v1/dns/zones/"+url.PathEscape(zoneID)+"/records", q, nil, &resp); err != nil {
			return nil, err
		}
		for _, s := range resp.Records {
			// The API's name filter matches substrings.
			if name != "" && !strings.EqualFold(s.Name, name) {
				continue
			}
			if typ != "" && s.Type != typ {
				continue
			}
			s.Name = strings.ToLower(s.Name)
			out = append(out, s)
		}
		total, _ := strconv.Atoi(resp.TotalCount.String())
		if len(resp.Records) < recordsPageSize || (page+1)*recordsPageSize >= total {
			return out, nil
		}
	}
}

// setKey identifies a record set.
type setKey struct{ name, typ string }

// loadRecordSets fetches the record sets for the given names (any type when
// the key's type is empty). One name is fetched with a filtered query; more
// than one with a single listing of the zone, to keep the number of calls low.
func (c *client) loadRecordSets(ctx context.Context, zoneID string, keys []setKey) ([]recordSet, error) {
	if len(keys) == 1 {
		return c.listRecordSets(ctx, zoneID, keys[0].name, keys[0].typ)
	}
	all, err := c.listRecordSets(ctx, zoneID, "", "")
	if err != nil {
		return nil, err
	}
	var out []recordSet
	for _, s := range all {
		for _, k := range keys {
			if s.Name == k.name && (k.typ == "" || s.Type == k.typ) {
				out = append(out, s)
				break
			}
		}
	}
	return out, nil
}

func (c *client) putRecordSet(ctx context.Context, zoneID string, s recordSet) error {
	body := struct {
		Record recordSet `json:"record"`
	}{Record: s}
	return c.do(ctx, http.MethodPut, "/v1/dns/zones/"+url.PathEscape(zoneID)+"/records", nil, body, nil)
}

func (c *client) deleteRecordSet(ctx context.Context, zoneID, name, typ string) error {
	q := url.Values{"name": {name}, "type": {typ}}
	err := c.do(ctx, http.MethodDelete, "/v1/dns/zones/"+url.PathEscape(zoneID)+"/records", q, nil, nil)
	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
		return nil
	}
	return err
}

// APIError is an error answer from the NodeRings API.
type APIError struct {
	StatusCode int
	Message    string
}

func (e *APIError) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("noderings: API answered HTTP %d", e.StatusCode)
	}
	return fmt.Sprintf("noderings: API answered HTTP %d: %s", e.StatusCode, e.Message)
}

func (c *client) do(ctx context.Context, method, path string, q url.Values, in, out any) error {
	if c.token == "" {
		return fmt.Errorf("noderings: no API token (set api_token or %s)", EnvAPIToken)
	}
	u := c.baseURL + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	var payload []byte
	if in != nil {
		var err error
		if payload, err = json.Marshal(in); err != nil {
			return err
		}
	}

	for attempt := 0; ; attempt++ {
		status, body, err := c.send(ctx, method, u, payload)
		retry := err != nil || status == http.StatusTooManyRequests || status >= 500
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !retry || attempt >= len(retryWaits) {
			if err != nil {
				return fmt.Errorf("noderings: %s %s: %w", method, path, err)
			}
			if status < 200 || status > 299 {
				return apiError(status, body)
			}
			if out != nil && len(body) > 0 {
				if err := json.Unmarshal(body, out); err != nil {
					return fmt.Errorf("noderings: decoding %s %s: %w", method, path, err)
				}
			}
			return nil
		}
		t := time.NewTimer(retryWaits[attempt])
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
}

func (c *client) send(ctx context.Context, method, u string, payload []byte) (int, []byte, error) {
	var body io.Reader
	if payload != nil {
		body = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.organizationID != "" {
		req.Header.Set("X-Organization-ID", c.organizationID)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return 0, nil, err
	}
	return resp.StatusCode, b, nil
}

func apiError(status int, body []byte) error {
	var e struct {
		Message string `json:"message"`
	}
	_ = json.Unmarshal(body, &e)
	return &APIError{StatusCode: status, Message: e.Message}
}
