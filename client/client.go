package client

import (
	"net/http"
	"sync"

	"github.com/pbergman/provider"
)

type ApiClient interface {
	provider.Client
	provider.ZoneAwareClient
}

func NewClient(config Config) ApiClient {

	var object = &client{
		buf: NewBufPool(),
	}

	var transporter http.RoundTripper = http.DefaultTransport

	if v, ok := config.(provider.DebugConfig); ok {
		transporter = &provider.DebugTransport{
			RoundTripper: transporter,
			Config:       v,
		}
	}

	transporter = &transport{
		RoundTripper: transporter,
		config:       config,
	}

	object.client = &http.Client{
		Transport: transporter,
	}

	return object
}

type client struct {
	client *http.Client
	buf    *sync.Pool
}

var (
	_ provider.Client          = (*client)(nil)
	_ provider.ZoneAwareClient = (*client)(nil)
)
