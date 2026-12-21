package netsite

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

// defaultBaseURL is the netsite API. Paths in this file include the /v1 prefix.
const defaultBaseURL = "https://api.netsite.app"

// defaultUserAgent identifies this provider in requests to the Netsite API.
// Provider.UserAgent overrides it.
const defaultUserAgent = "libdns-netsite (+https://github.com/libdns/netsite)"

// maxAttempts is how often a request is tried when the API asks us to come
// back later (429 rate limit, or 409 DNS_ZONE_LOCKED).
const maxAttempts = 3

// client is a minimal HTTP client for the netsite DNS API.
type client struct {
	baseURL    string
	token      string
	httpClient *http.Client
	userAgent  string
}

// Error is returned when the netsite API answers with an error.
type Error struct {
	HTTPStatus int
	Code       string // e.g. DOMAIN_NOT_FOUND, see the API's error code table
	Message    string
	RequestID  string // Netsite's id for the request; include it in support requests
	retryAfter time.Duration
	outcomes   []apiBatchOutcome
}

// Error returns the code, message, HTTP status and request id in one line.
func (e *Error) Error() string {
	return fmt.Sprintf("netsite: %s: %s (HTTP %d, request %s)", e.Code, e.Message, e.HTTPStatus, e.RequestID)
}

// listZones returns the domains the API key can reach.
func (c *client) listZones(ctx context.Context) ([]apiZone, error) {
	var zones []apiZone
	err := c.do(ctx, http.MethodGet, "/v1/domains/dns/zones", nil, &zones)
	return zones, err
}

// getZone returns the zone's serial and records.
func (c *client) getZone(ctx context.Context, domain string) (apiZoneDetail, error) {
	var zone apiZoneDetail
	err := c.do(ctx, http.MethodGet, "/v1/domains/"+url.PathEscape(domain)+"/dns", nil, &zone)
	return zone, err
}

// batch applies several record operations in one request. The API applies
// each operation on its own; check every outcome. A batch where nothing was
// applied comes back as an *Error that still carries the outcomes.
func (c *client) batch(ctx context.Context, domain string, req apiBatchRequest) ([]apiBatchOutcome, error) {
	var res apiBatchResult
	err := c.do(ctx, http.MethodPost, "/v1/domains/"+url.PathEscape(domain)+"/dns/records/batch", req, &res)
	var apiErr *Error
	if errors.As(err, &apiErr) && len(apiErr.outcomes) > 0 {
		return apiErr.outcomes, err
	}
	return res.Outcomes, err
}

// do sends a request and decodes the data of the response envelope into out,
// retrying when the API asks us to wait.
func (c *client) do(ctx context.Context, method, path string, body, out any) error {
	for attempt := 1; ; attempt++ {
		err := c.doOnce(ctx, method, path, body, out)
		var apiErr *Error
		retryable := errors.As(err, &apiErr) && (apiErr.HTTPStatus == http.StatusTooManyRequests || apiErr.Code == "DNS_ZONE_LOCKED")
		if !retryable || attempt == maxAttempts {
			return err
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%w (gave up waiting %s to retry: %w)", err, apiErr.retryAfter, ctx.Err())
		case <-time.After(apiErr.retryAfter):
		}
	}
}

func (c *client) doOnce(ctx context.Context, method, path string, body, out any) error {
	var reqBody io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("netsite: encoding request: %w", err)
		}
		reqBody = bytes.NewReader(b)
	}

	req, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(c.baseURL, "/")+path, reqBody)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.userAgent)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("netsite: %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNoContent {
		return nil
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return fmt.Errorf("netsite: %s %s: reading response: %w", method, path, err)
	}

	// The envelope's data is decoded straight into out.
	env := apiResponse[json.RawMessage]{}
	if err := json.Unmarshal(raw, &env); err != nil {
		// Not JSON, e.g. an HTML error page from a proxy.
		return &Error{
			HTTPStatus: resp.StatusCode,
			Code:       "UNEXPECTED_RESPONSE",
			Message:    fmt.Sprintf("%s %s: %s", method, path, truncate(string(raw), 200)),
			retryAfter: retryAfter(resp, 0),
		}
	}

	if resp.StatusCode >= 300 || !env.Success {
		e := &Error{HTTPStatus: resp.StatusCode, RequestID: env.Meta.RequestID, Code: "UNKNOWN"}
		if env.Error != nil {
			e.Code = env.Error.Code
			e.Message = env.Error.Message
			if len(env.Error.Errors) > 0 {
				fields, _ := json.Marshal(env.Error.Errors)
				e.Message += " " + string(fields)
			}
			e.outcomes = env.Error.Outcomes
			e.retryAfter = retryAfter(resp, env.Error.RetryAfterSeconds)
		}
		return e
	}

	if out == nil || len(env.Data) == 0 {
		return nil
	}
	if err := json.Unmarshal(env.Data, out); err != nil {
		return fmt.Errorf("netsite: %s %s: decoding response: %w", method, path, err)
	}
	return nil
}

// retryAfter reads how long the API wants us to wait, from the Retry-After
// header or the error body, defaulting to one second.
func retryAfter(resp *http.Response, fromBody int) time.Duration {
	secs := fromBody
	if h, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && h > secs {
		secs = h
	}
	return time.Duration(max(secs, 1)) * time.Second
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}
