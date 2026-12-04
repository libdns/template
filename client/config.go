package client

import (
	"net/url"

	"github.com/pbergman/provider"
)

type Config interface {
	GetBaseUri() *url.URL
	GetApiToken() string
	GetUserAgent() string

	provider.DebugConfig
}
