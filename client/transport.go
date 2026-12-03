package client

import (
	"net/http"
)

type transport struct {
	http.RoundTripper
	config Config
}

func (t *transport) RoundTrip(req *http.Request) (*http.Response, error) {

	if uri := t.config.GetBaseUri(); uri != nil {
		req.URL = uri.ResolveReference(req.URL)
	}

	req.Header.Set("authorization", "Bearer "+t.config.GetApiToken())
	req.Header.Set("accept", "*/*")
	req.Header.Set("user-agent", "libdns/hostinger 0.0")
	req.Header.Set("content-type", "application/json")

	return t.RoundTripper.RoundTrip(req)
}
