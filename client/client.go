// Package client implements the Openprovider DNS API.
package client

import (
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/libdns/openprovider/internal/gate"
)

const defaultAPIURL = "https://api.openprovider.eu/v1"

const minimumRecordTTL = 600

const tokenLifetime = 48 * time.Hour

const tokenRefreshSkew = 5 * time.Minute

const maxAuthenticationRetries = 3

var defaultHTTPClient = &http.Client{Timeout: 30 * time.Second}

// Client is a small Openprovider DNS client. It intentionally exposes only
// operations needed to implement libdns record management.
type Client struct {
	Username string `json:"username,omitempty"` // Username is the Openprovider account name.
	Password string `json:"-"`                  // Password is the Openprovider account password.
	IP       string `json:"ip,omitempty"`       // IP is the source IP sent to the login endpoint.
	BaseURL  string `json:"base_url,omitempty"` // BaseURL is the API endpoint.

	HTTPClient *http.Client `json:"-"` // HTTPClient performs HTTP requests.
	// UserAgent defaults to "libdns_openprovider".
	UserAgent string `json:"user_agent,omitempty"`
	// MaxAttempts limits read and login attempts to 1-10. Zero defaults to three.
	MaxAttempts int `json:"max_attempts,omitempty"`
	// TimeoutSeconds overrides the per-attempt HTTP timeout in seconds.
	TimeoutSeconds int `json:"timeout_seconds,omitempty"`
	authMu         sync.Mutex
	token          string
	tokenRefreshAt time.Time
	gate           gate.Gate
}

// NewClient creates an Openprovider API client.
func NewClient(token, baseURL string) *Client {
	if baseURL == "" {
		baseURL = defaultAPIURL
	}

	return &Client{token: token, BaseURL: strings.TrimRight(baseURL, "/"), HTTPClient: defaultHTTPClient}
}

// NewClientWithCredentials creates an Openprovider API client that logs in
// lazily with username and password when its first API request is made.
func NewClientWithCredentials(username, password, ip, baseURL string) *Client {
	client := NewClient("", baseURL)
	client.Username = username
	client.Password = password
	client.IP = ip

	return client
}
