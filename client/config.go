package client

import (
	"net/url"

	"github.com/pbergman/http-client-utils"
)

type Config interface {
	GetBaseUri() *url.URL
	GetApiToken() string
	GetUserAgent() string
	GetMaxAttempts() int
	GetRetryCodes() []int
	clientutils.DebugConfig
}
