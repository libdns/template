package client

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

func (c *Client) do(ctx context.Context, method, path string, body, result any) error {
	if err := c.ensureToken(ctx); err != nil {
		return err
	}

	for authRetry := 0; ; authRetry++ {
		token := c.bearerToken()
		err := c.doRequest(ctx, method, path, body, result, token)
		var statusErr *httpStatusError
		if !errors.As(err, &statusErr) || statusErr.statusCode != http.StatusUnauthorized || c.Username == "" || c.Password == "" || authRetry >= maxAuthenticationRetries {
			return err
		}

		c.invalidateCredentialToken(token)
		if err := c.ensureToken(ctx); err != nil {
			return err
		}
	}
}

func (c *Client) doRequest(ctx context.Context, method, path string, body, result any, token string) error {
	baseURL, err := url.Parse(c.BaseURL)
	if err != nil || !strings.EqualFold(baseURL.Scheme, "https") || baseURL.Host == "" {
		return fmt.Errorf("openprovider: API URL must be an absolute HTTPS URL")
	}

	var data []byte
	if body != nil {
		data, err = json.Marshal(body)
		if err != nil {
			return err
		}
	}

	client := c.HTTPClient
	if client == nil {
		client = defaultHTTPClient
	}
	clientCopy := *client
	checkRedirect := client.CheckRedirect
	clientCopy.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL == nil || !strings.EqualFold(req.URL.Scheme, "https") {
			return fmt.Errorf("openprovider: refusing non-HTTPS redirect")
		}
		if checkRedirect != nil {
			if err := checkRedirect(req, via); err != nil {
				return err
			}
			if req.URL == nil || !strings.EqualFold(req.URL.Scheme, "https") {
				return fmt.Errorf("openprovider: refusing non-HTTPS redirect")
			}
			return nil
		}
		if len(via) >= 10 {
			return http.ErrUseLastResponse
		}
		return nil
	}

	maxAttempts := c.MaxAttempts
	if maxAttempts < 0 || maxAttempts > 10 {
		return fmt.Errorf("openprovider: max_attempts must be between 0 and 10")
	}
	if c.TimeoutSeconds < 0 || int64(c.TimeoutSeconds) > int64((1<<63-1)/time.Second) {
		return fmt.Errorf("openprovider: timeout_seconds must be nonnegative and fit in a time.Duration")
	}
	if maxAttempts == 0 {
		maxAttempts = 3
	}
	// Only reads and login can be safely repeated after an ambiguous failure.
	if method != http.MethodGet && path != "/auth/login" {
		maxAttempts = 1
	}
	if c.TimeoutSeconds > 0 {
		clientCopy.Timeout = time.Duration(c.TimeoutSeconds) * time.Second
	}
	for attempt := 0; attempt < maxAttempts; attempt++ {
		req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, bytes.NewReader(data))
		if err != nil {
			return err
		}

		req.Header.Set("User-Agent", cmp.Or(c.UserAgent, "libdns_openprovider"))
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Content-Type", "application/json")
		if path != "/auth/login" && token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}

		resp, err := clientCopy.Do(req)
		if err != nil {
			if attempt+1 == maxAttempts || ctx.Err() != nil {
				return err
			}

			if err := retryDelay(ctx, attempt); err != nil {
				return err
			}

			continue
		}

		retryable := resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			status := resp.Status
			body, readErr := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
			resp.Body.Close()

			if retryable && attempt+1 < maxAttempts {
				if err := retryDelay(ctx, attempt); err != nil {
					return err
				}

				continue
			}

			message := fmt.Sprintf("openprovider API: HTTP %s", status)
			if readErr == nil && strings.TrimSpace(string(body)) != "" {
				message += ": " + strings.TrimSpace(string(body))
			}

			return &httpStatusError{statusCode: resp.StatusCode, message: message}
		}

		err = json.NewDecoder(resp.Body).Decode(result)
		resp.Body.Close()

		return err
	}

	return fmt.Errorf("openprovider API: request failed")
}

type httpStatusError struct {
	statusCode int
	message    string
}

func (e *httpStatusError) Error() string {
	return e.message
}

func retryDelay(ctx context.Context, attempt int) error {
	timer := time.NewTimer(time.Duration(attempt+1) * 100 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
