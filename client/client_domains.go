package client

import (
	"context"
	"net/http"

	"github.com/pbergman/libdns-provider"
)

type Domain struct {
	Name string `json:"domain"`
}

type DomainName string

func (d DomainName) Name() string {
	return string(d)
}

func (c *client) Domains(ctx context.Context) ([]provider.Domain, error) {

	var data []*Domain

	if err := c.send(ctx, "domains/v1/portfolio", http.MethodGet, nil, &data); err != nil {
		return nil, err
	}

	var domains = make([]provider.Domain, len(data))

	for i, domain := range data {
		domains[i] = DomainName(domain.Name)
	}

	return domains, nil
}
