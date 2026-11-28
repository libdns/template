package muumuu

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
)

// baseURLProduction is the base URL of the production Muumuu Domain API v2.
const baseURLProduction = "https://muumuu-domain.com/api/v2"

// client is a minimal client for the parts of the Muumuu Domain API v2 that
// this package uses. It sends every request through retryClient.
type client struct {
	token     string
	baseURL   *url.URL
	userAgent string
	http      *retryClient
}

// newClient returns a client that authenticates with token. An empty baseURL
// selects the production API.
func newClient(token, baseURL string, hc *retryClient) (*client, error) {
	if baseURL == "" {
		baseURL = baseURLProduction
	}
	u, err := url.Parse(strings.TrimRight(baseURL, "/"))
	if err != nil {
		return nil, fmt.Errorf("invalid base URL %q: %w", baseURL, err)
	}
	return &client{token: token, baseURL: u, userAgent: userAgent, http: hc}, nil
}

// domain is a domain registered in the Muumuu Domain account.
type domain struct {
	ID   string `json:"id"`
	FQDN string `json:"fqdn"`
}

// dnsRecord is a DNS record as the API represents it.
type dnsRecord struct {
	ID       int64  `json:"id"`
	FQDN     string `json:"fqdn"`
	Type     string `json:"type"`
	Value    string `json:"value"`
	TTL      int    `json:"ttl"`
	Priority *int   `json:"priority,omitempty"`
}

// pageMeta is the pagination information in a list response.
type pageMeta struct {
	Total    int `json:"total"`
	Page     int `json:"page"`
	PageSize int `json:"page-size"`
}

// createRecordInput is the request body of a record creation. The TTL is
// never sent because the API fixes it at 3600 seconds.
type createRecordInput struct {
	FQDN     string `json:"fqdn"`
	Type     string `json:"type"`
	Value    string `json:"value"`
	Priority *int   `json:"priority,omitempty"`
}

// updateRecordInput is the request body of a record update. A nil field is
// left unchanged.
type updateRecordInput struct {
	Value    *string `json:"value,omitempty"`
	Priority *int    `json:"priority,omitempty"`
}

// errorDetail is one entry of the "details" array in an API error body.
type errorDetail struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

// responseError is an error response (any non-2xx status) from the API.
type responseError struct {
	StatusCode int           `json:"-"`
	Code       string        `json:"code"`
	Message    string        `json:"message"`
	Details    []errorDetail `json:"details,omitempty"`
}

// Error implements the error interface. newResponseError replaces the token
// with "[redacted]" in every field, so neither this text nor the fields
// contain the token, even if the server echoes it.
func (e *responseError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "muumuu-domain: %d", e.StatusCode)
	if e.Code != "" {
		fmt.Fprintf(&b, " %s", e.Code)
	}
	if e.Message != "" {
		fmt.Fprintf(&b, ": %s", e.Message)
	}
	for _, d := range e.Details {
		fmt.Fprintf(&b, " [%s: %s]", d.Field, d.Message)
	}
	return b.String()
}

// maxErrorBody is the maximum number of bytes read from an error response body.
const maxErrorBody = 1 << 20

// newResponseError builds an error from a non-2xx response. It uses the
// {"error":{...}} body when present, and otherwise the raw body text. At most
// maxErrorBody bytes of the body are read. If the message is empty, the HTTP
// status text is used. token is replaced with "[redacted]" in code, message
// and details.
func newResponseError(resp *http.Response, token string) error {
	e := &responseError{StatusCode: resp.StatusCode}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody))
	if err != nil {
		return errors.Join(e, err)
	}
	var r struct {
		Error *responseError `json:"error"`
	}
	if json.Unmarshal(body, &r) == nil && r.Error != nil {
		e = r.Error
		e.StatusCode = resp.StatusCode
	} else {
		e.Message = strings.TrimSpace(string(body))
	}
	if e.Message == "" {
		e.Message = http.StatusText(resp.StatusCode)
	}
	e.redact(token)
	return e
}

// redact replaces token with "[redacted]" in every text field of the error.
func (e *responseError) redact(token string) {
	if token == "" {
		return
	}
	hide := func(s string) string { return strings.ReplaceAll(s, token, "[redacted]") }
	e.Code, e.Message = hide(e.Code), hide(e.Message)
	for i := range e.Details {
		e.Details[i].Field, e.Details[i].Message = hide(e.Details[i].Field), hide(e.Details[i].Message)
	}
}

// envelope is the common response shape: {"data": ..., "meta": ...}.
type envelope[T any] struct {
	Data T         `json:"data"`
	Meta *pageMeta `json:"meta,omitempty"`
}

// do sends a request and decodes the JSON response into out. A nil out
// discards the body (for 204 responses).
func (c *client) do(ctx context.Context, method, path string, query url.Values, body, out any) error {
	rawPath := c.baseURL.EscapedPath() + path
	unescaped, err := url.PathUnescape(rawPath)
	if err != nil {
		return err
	}
	u := *c.baseURL
	u.Path = unescaped
	u.RawPath = rawPath
	u.RawQuery = query.Encode()

	var buf io.Reader
	if body != nil {
		b := &bytes.Buffer{}
		enc := json.NewEncoder(b)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(body); err != nil {
			return err
		}
		buf = b
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), buf)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.userAgent)
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode/100 != 2 {
		return newResponseError(resp, c.token)
	}
	if out == nil {
		return nil
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		return fmt.Errorf("failed to decode response: %w", err)
	}
	return nil
}

// pageQuery returns the page and page-size query parameters. A zero value
// leaves the parameter out.
func pageQuery(page, size int) url.Values {
	q := url.Values{}
	if page != 0 {
		q.Set("page", strconv.Itoa(page))
	}
	if size != 0 {
		q.Set("page-size", strconv.Itoa(size))
	}
	return q
}

// getDomains lists the domains the token can operate (GET /me/domains).
// A non-empty fqdn restricts the result to an exact match.
func (c *client) getDomains(ctx context.Context, fqdn string, page, size int) ([]domain, pageMeta, error) {
	q := pageQuery(page, size)
	if fqdn != "" {
		q.Set("fqdn", fqdn)
	}
	var r envelope[[]domain]
	if err := c.do(ctx, http.MethodGet, "/me/domains", q, nil, &r); err != nil {
		return nil, pageMeta{}, err
	}
	return r.Data, r.meta(), nil
}

// getDNSRecords lists the records of a domain (GET /me/domains/{id}/dns-records).
func (c *client) getDNSRecords(ctx context.Context, domainID string, page, size int) ([]dnsRecord, pageMeta, error) {
	var r envelope[[]dnsRecord]
	if err := c.do(ctx, http.MethodGet, recordsPath(domainID), pageQuery(page, size), nil, &r); err != nil {
		return nil, pageMeta{}, err
	}
	return r.Data, r.meta(), nil
}

// createDNSRecord creates a record (POST /me/domains/{id}/dns-records).
func (c *client) createDNSRecord(ctx context.Context, domainID string, in createRecordInput) (*dnsRecord, error) {
	var r envelope[dnsRecord]
	if err := c.do(ctx, http.MethodPost, recordsPath(domainID), nil, in, &r); err != nil {
		return nil, err
	}
	return &r.Data, nil
}

// updateDNSRecord updates a record (PATCH /me/domains/{id}/dns-records/{record-id}).
func (c *client) updateDNSRecord(ctx context.Context, domainID string, recordID int64, in updateRecordInput) (*dnsRecord, error) {
	var r envelope[dnsRecord]
	if err := c.do(ctx, http.MethodPatch, recordPath(domainID, recordID), nil, in, &r); err != nil {
		return nil, err
	}
	return &r.Data, nil
}

// deleteDNSRecord deletes a record (DELETE /me/domains/{id}/dns-records/{record-id}).
func (c *client) deleteDNSRecord(ctx context.Context, domainID string, recordID int64) error {
	return c.do(ctx, http.MethodDelete, recordPath(domainID, recordID), nil, nil, nil)
}

// meta returns the pagination information, or the zero value if the response had none.
func (e *envelope[T]) meta() pageMeta {
	if e.Meta == nil {
		return pageMeta{}
	}
	return *e.Meta
}

// recordsPath returns the path of the record collection of a domain.
func recordsPath(domainID string) string {
	return "/me/domains/" + url.PathEscape(domainID) + "/dns-records"
}

// recordPath returns the path of a single record.
func recordPath(domainID string, recordID int64) string {
	return recordsPath(domainID) + "/" + strconv.FormatInt(recordID, 10)
}
