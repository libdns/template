package client

import (
	"net/http"
)

type transport struct {
	http.RoundTripper
	config Config
}

func (t *transport) RoundTrip(original *http.Request) (*http.Response, error) {

	var request = original.Clone(original.Context())

	if uri := t.config.GetBaseUri(); uri != nil {
		request.URL = uri.ResolveReference(request.URL)
	}

	request.Header.Set("authorization", "Bearer "+t.config.GetApiToken())
	request.Header.Set("accept", "*/*")
	request.Header.Set("content-type", "application/json")

	if ua := t.config.GetUserAgent(); ua != "" {
		request.Header.Set("user-agent", ua)
	}

	return t.RoundTripper.RoundTrip(request)
}
