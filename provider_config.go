package openprovider

import (
	"context"
	"os"

	"github.com/libdns/openprovider/client"
)

type dnsClient interface {
	GetZone(context.Context, string) (client.Zone, error)
	ListZones(context.Context) ([]client.Zone, error)
	UpdateRecords(context.Context, string, client.RecordUpdates) error
}

func (p *Provider) client() dnsClient {
	p.clientOnce.Do(func() {
		username := p.Username
		password := p.Password
		ip := p.IP

		if username == "" {
			username = os.Getenv("OPENPROVIDER_USERNAME")
		}

		if password == "" {
			password = os.Getenv("OPENPROVIDER_PASSWORD")
		}

		if ip == "" {
			ip = os.Getenv("OPENPROVIDER_IP")
		}

		if ip == "" {
			ip = "0.0.0.0"
		}

		c := client.NewClientWithCredentials(username, password, ip, p.APIURL)
		c.UserAgent = p.UserAgent
		c.MaxAttempts = p.MaxAttempts
		c.TimeoutSeconds = p.TimeoutSeconds
		p.apiClient = c
	})

	return p.apiClient
}
