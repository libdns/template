package muumuu

import (
	"context"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	// defaultRetryBackoff is the initial wait before retrying a 5xx response or
	// a connection error. It doubles on every retry (200ms, 400ms, 800ms).
	defaultRetryBackoff = 200 * time.Millisecond

	// maxRetries is the maximum number of retries for a 5xx response or a connection error.
	maxRetries = 3

	// maxRetryAfter is the longest Retry-After wait accepted for a 429 response.
	maxRetryAfter = 5 * time.Second
)

// retryClient is an HTTP client that retries failed requests.
//
//   - 429 (every method): if Retry-After is 5 seconds or less, wait and retry
//     exactly once.
//   - 5xx and connection errors: only GET and DELETE are retried, up to 3 times.
//     POST and PATCH are not retried in this case, to avoid duplicate creation
//     and double updates.
//   - A canceled context returns immediately.
type retryClient struct {
	base    *http.Client
	backoff time.Duration
}

// Do sends a request and retries it when appropriate.
func (c *retryClient) Do(req *http.Request) (*http.Response, error) {
	ctx := req.Context()
	idempotent := req.Method == http.MethodGet || req.Method == http.MethodDelete
	retried429 := false

	for attempt := 0; ; attempt++ {
		r, err := cloneForRetry(req)
		if err != nil {
			return nil, err
		}
		resp, err := c.base.Do(r)
		if err != nil {
			if ctx.Err() != nil || !idempotent || attempt >= maxRetries {
				return nil, err
			}
			if err := sleep(ctx, c.backoff<<attempt); err != nil {
				return nil, err
			}
			continue
		}

		switch {
		case resp.StatusCode == http.StatusTooManyRequests:
			wait, ok := retryAfter(resp)
			if retried429 || !ok || wait > maxRetryAfter {
				return resp, nil
			}
			retried429 = true
			discard(resp)
			if err := sleep(ctx, wait); err != nil {
				return nil, err
			}
		case resp.StatusCode >= 500 && idempotent && attempt < maxRetries:
			discard(resp)
			if err := sleep(ctx, c.backoff<<attempt); err != nil {
				return nil, err
			}
		default:
			return resp, nil
		}
	}
}

// cloneForRetry returns a copy of the request with its body rewound so it can be sent again.
func cloneForRetry(req *http.Request) (*http.Request, error) {
	r := req.Clone(req.Context())
	if req.GetBody != nil {
		body, err := req.GetBody()
		if err != nil {
			return nil, err
		}
		r.Body = body
	}
	return r, nil
}

// retryAfter returns the number of seconds in the Retry-After header. It
// returns false if the header is missing or cannot be read as seconds.
func retryAfter(resp *http.Response) (time.Duration, bool) {
	s := strings.TrimSpace(resp.Header.Get("Retry-After"))
	if s == "" {
		return 0, false
	}
	sec, err := strconv.Atoi(s)
	if err != nil || sec < 0 {
		return 0, false
	}
	return time.Duration(sec) * time.Second, true
}

// discard drains and closes a response so the connection can be reused.
func discard(resp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()
}

// sleep waits for d. If the context is canceled, it returns that error immediately.
func sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
