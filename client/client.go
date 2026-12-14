package client

import (
	"net/http"

	"github.com/pbergman/http-client-utils"
	"github.com/pbergman/libdns-provider"
)

type ApiClient interface {
	provider.Client
	provider.ZoneAwareClient
}

func NewClient(config Config) ApiClient {

	var object = &client{
		buf: clientutils.NewBufferPool(),
	}

	var transporter = http.DefaultTransport

	if v, ok := config.(clientutils.DebugConfig); ok {
		transporter = clientutils.NewDebugTransport(transporter, v)
	}

	transporter = clientutils.NewTransportHandler(
		transporter,
		clientutils.BaseURIModifier(config.GetBaseUri()),
		clientutils.UserAgentModifier[client](config.GetUserAgent()),
		clientutils.HeadersModifier(map[string][]string{
			"Content-Type":  {"application/json"},
			"Accept":        {"application/json"},
			"Authorization": {"Bearer " + config.GetApiToken()},
		}),
	)

	if config.GetMaxAttempts() > 1 && len(config.GetRetryCodes()) > 0 {
		transporter = clientutils.NewRetryTransport(
			transporter,
			config,
			clientutils.NewDebugLogger(config, clientutils.OutputVerbose),
			RetryAfterDelay,
		)
	}

	object.client = &http.Client{
		Transport: clientutils.SetBufferPool(transporter, object.buf),
	}

	return object
}

type client struct {
	client *http.Client
	buf    *clientutils.BufferPool
}

var (
	_ provider.Client          = (*client)(nil)
	_ provider.ZoneAwareClient = (*client)(nil)
)
