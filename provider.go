// Package muumuu implements a libdns provider for the Muumuu Domain API v2.
//
// It requires a Muumuu Domain personal access token (PAT) with the
// permissions domains:read, dns:read and dns:write. PATs expire.
//
// The TTL of every Muumuu Domain DNS record is fixed at 3600 seconds. The TTL
// of input records is ignored, and returned records carry the TTL the API
// reports.
package muumuu

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/libdns/libdns"
)

const (
	// userAgent is the User-Agent header sent to the API.
	userAgent = "libdns-muumuu"

	// httpTimeout is the timeout of a single HTTP request.
	// An earlier context deadline takes precedence.
	httpTimeout = 30 * time.Second

	// pageSize is the number of items requested per page when listing.
	pageSize = 100

	// maxPages is the upper limit of pages fetched when listing. It avoids an
	// endless loop caused by a misbehaving server.
	maxPages = 100
)

// Provider manages DNS records through the Muumuu Domain API v2. It
// implements libdns.RecordGetter, RecordAppender, RecordSetter, RecordDeleter
// and ZoneLister.
//
// There is no constructor: create a Provider from its zero value and set
// APIToken. The internal state is created lazily on first use. All methods are
// safe for concurrent use; writes to the same zone are serialized.
type Provider struct {
	// APIToken is a Muumuu Domain API v2 personal access token (PAT). It needs
	// the permissions domains:read, dns:read and dns:write. A PAT has an
	// expiry date, so replace it before it expires. The token is read on every
	// call. Every method returns an error without calling the API if it is empty.
	APIToken string `json:"api_token,omitempty"`

	// baseURL points the provider at an httptest server in tests. If empty, the
	// production URL is used. It is deliberately not exported so that the token
	// cannot be sent to an unintended destination.
	baseURL string

	// retryBackoff is the initial wait before retrying a 5xx response or a
	// connection error. If zero, the default is used. Tests shorten it.
	retryBackoff time.Duration

	once  sync.Once
	state *state
}

// state is the internal state, created lazily on first use.
type state struct {
	httpClient *retryClient

	mu    sync.Mutex               // Protects locks and ids.
	locks map[string]chan struct{} // Per-zone write locks (channels of capacity 1).
	ids   map[string]string        // Per-zone cache of domain IDs.
}

var (
	_ libdns.RecordGetter   = (*Provider)(nil)
	_ libdns.RecordAppender = (*Provider)(nil)
	_ libdns.RecordSetter   = (*Provider)(nil)
	_ libdns.RecordDeleter  = (*Provider)(nil)
	_ libdns.ZoneLister     = (*Provider)(nil)
)

// init creates the internal state exactly once.
func (p *Provider) init() *state {
	p.once.Do(func() {
		backoff := p.retryBackoff
		if backoff <= 0 {
			backoff = defaultRetryBackoff
		}
		p.state = &state{
			httpClient: &retryClient{
				base:    &http.Client{Timeout: httpTimeout},
				backoff: backoff,
			},
			locks: make(map[string]chan struct{}),
			ids:   make(map[string]string),
		}
	})
	return p.state
}

// api returns an API client. The token is read from APIToken on every call.
// If APIToken is empty, it returns an error without calling the API.
func (p *Provider) api() (*client, error) {
	if p.APIToken == "" {
		return nil, errors.New("muumuu: APIToken is empty")
	}
	return newClient(p.APIToken, p.baseURL, p.init().httpClient)
}

// lockZone acquires the write lock of a zone and returns a function that
// releases it. If the context is canceled while waiting, it returns that error
// without taking the lock.
func (p *Provider) lockZone(ctx context.Context, zone string) (func(), error) {
	st := p.init()
	st.mu.Lock()
	l, ok := st.locks[zone]
	if !ok {
		l = make(chan struct{}, 1)
		st.locks[zone] = l
	}
	st.mu.Unlock()
	select {
	case l <- struct{}{}:
		return func() { <-l }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// dropDomainID discards the cached domain ID of a zone.
func (p *Provider) dropDomainID(zone string) {
	st := p.init()
	st.mu.Lock()
	delete(st.ids, zone)
	st.mu.Unlock()
}

// domainID returns the domain ID that corresponds to a zone. If the zone does
// not exactly match a registered domain, it returns an error rather than
// guessing a parent zone.
func (p *Provider) domainID(ctx context.Context, c *client, zone string) (string, error) {
	st := p.init()
	st.mu.Lock()
	id, ok := st.ids[zone]
	st.mu.Unlock()
	if ok {
		return id, nil
	}

	domains, _, err := c.getDomains(ctx, strings.TrimSuffix(zone, "."), 0, 0)
	if err != nil {
		return "", p.wrap("resolve domain", err)
	}
	for _, d := range domains {
		if strings.EqualFold(strings.TrimSuffix(d.FQDN, "."), strings.TrimSuffix(zone, ".")) {
			st.mu.Lock()
			st.ids[zone] = d.ID
			st.mu.Unlock()
			return d.ID, nil
		}
	}
	return "", fmt.Errorf("muumuu: zone %q is not among the domains this token can operate", zone)
}

// ListZones returns the domains this token can operate.
func (p *Provider) ListZones(ctx context.Context) ([]libdns.Zone, error) {
	c, err := p.api()
	if err != nil {
		return nil, err
	}
	var zones []libdns.Zone
	total := 0
	for page := 1; page <= maxPages; page++ {
		domains, meta, err := c.getDomains(ctx, "", page, pageSize)
		if err != nil {
			return zones, p.wrap("list domains", err)
		}
		for _, d := range domains {
			zones = append(zones, libdns.Zone{Name: strings.TrimSuffix(d.FQDN, ".") + "."})
		}
		total += len(domains)
		if pageDone(len(domains), total, meta.Total) {
			break
		}
	}
	return zones, nil
}

// pageDone reports whether listing can stop. n is the number of items on this
// page, got is the running total, and total is the "total" from the response
// meta.
func pageDone(n, got, total int) bool {
	if n == 0 {
		return true
	}
	if total > 0 {
		return got >= total
	}
	return n < pageSize
}

// apiError is an error whose text has the token removed. The original error
// is available through Unwrap.
type apiError struct {
	msg string
	err error
}

func (e *apiError) Error() string { return e.msg }
func (e *apiError) Unwrap() error { return e.err }

// maxMessageLen is the maximum length (in characters) of a message taken from an API response body.
const maxMessageLen = 200

// truncate shortens a string taken from an API response body to maxMessageLen characters.
func truncate(s string) string {
	if r := []rune(s); len(r) > maxMessageLen {
		return string(r[:maxMessageLen]) + "..."
	}
	return s
}

// wrap wraps an error from an API call into a form that never contains the
// token. Of the response body, only code, message and details (field: message)
// are included in the error text.
func (p *Provider) wrap(op string, err error) error {
	if err == nil {
		return nil
	}
	var detail string
	var apiErr *responseError
	switch {
	case errors.As(err, &apiErr) && (apiErr.StatusCode == http.StatusUnauthorized || apiErr.StatusCode == http.StatusForbidden):
		detail = fmt.Sprintf("HTTP %d: the token is invalid, expired, or lacks the required permission", apiErr.StatusCode)
	case errors.As(err, &apiErr):
		detail = fmt.Sprintf("HTTP %d %s: %s", apiErr.StatusCode, apiErr.Code, truncate(apiErr.Message))
		if len(apiErr.Details) > 0 {
			parts := make([]string, 0, len(apiErr.Details))
			for _, d := range apiErr.Details {
				parts = append(parts, truncate(d.Field)+": "+truncate(d.Message))
			}
			detail += " [" + strings.Join(parts, "; ") + "]"
		}
	default:
		detail = err.Error()
	}
	if p.APIToken != "" {
		detail = strings.ReplaceAll(detail, p.APIToken, "[redacted]")
	}
	return &apiError{msg: fmt.Sprintf("muumuu: %s: %s", op, detail), err: err}
}

// isStatus reports whether err is an API error with the given HTTP status.
func isStatus(err error, status int) bool {
	var apiErr *responseError
	return errors.As(err, &apiErr) && apiErr.StatusCode == status
}
