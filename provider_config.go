package hostinger

import (
	"net/url"
)

func (c *Provider) GetBaseUri() *url.URL {

	if nil == c.BaseUri {
		return nil
	}

	return (*url.URL)(c.BaseUri)
}

func (c *Provider) GetApiToken() string {
	return c.ApiToken
}

func (c *Provider) GetMaxAttempts() int {
	return c.MaxAttempts
}

func (c *Provider) GetRetryCodes() []int {
	return c.RetryCodes
}

func (c *Provider) GetUserAgent() string {
	return c.UserAgent
}
