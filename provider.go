package hostinger

import (
	"context"
	"io"
	"os"
	"sync"

	"github.com/libdns/hostinger/client"
	"github.com/libdns/libdns"
	"github.com/pbergman/provider"
)

type Client interface {
	provider.Client
	provider.ZoneAwareClient
}

type Provider struct {
	// ApiToken used for authentication can be generated here:
	// https://hpanel.hostinger.com/api
	ApiToken string `json:"api_token"`
	// BaseURI is the base URI used for API calls.
	// Default: https://developers.hostinger.com/api/
	BaseUri *ApiBaseUri `json:"base_uri"`
	// DebugLevel sets the verbosity for logging API requests and responses.
	DebugLevel provider.OutputLevel `json:"debug_level"`
	// DebugOut defines the output destination for debug logs.
	// Defaults to standard output (STDOUT).
	DebugOut io.Writer `json:"-"`
	// UserAgent identifies this client so it is easily distinguishable
	// among connected agents in the API panel.
	UserAgent string `json:"user_agent"`

	client Client
	pLock  sync.RWMutex
	cLock  sync.Mutex
}

func (p *Provider) getClient() Client {

	p.cLock.Lock()
	defer p.cLock.Unlock()

	if nil == p.client {

		if nil == p.BaseUri {
			p.BaseUri = DefaultApiBaseUri()
		}

		if nil == p.DebugOut {
			p.DebugOut = os.Stdout
		}

		if "" == p.UserAgent {
			p.UserAgent = DefaultUserAgent()
		}

		p.client = client.NewClient(p)
	}

	return p.client
}

func (p *Provider) GetRecords(ctx context.Context, zone string) ([]libdns.Record, error) {
	return provider.GetRecords(context.WithValue(ctx, client.SetActionCtxKey, client.SetActionGet), &p.pLock, p.getClient(), zone)
}

func (p *Provider) AppendRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	return provider.AppendRecords(context.WithValue(ctx, client.SetActionCtxKey, client.SetActionAppend), &p.pLock, p.getClient(), zone, recs)
}

func (p *Provider) SetRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	return provider.SetRecords(context.WithValue(ctx, client.SetActionCtxKey, client.SetActionSet), &p.pLock, p.getClient(), zone, recs)
}

func (p *Provider) DeleteRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	return provider.DeleteRecords(context.WithValue(ctx, client.SetActionCtxKey, client.SetActionDelete), &p.pLock, p.getClient(), zone, recs)
}

func (p *Provider) ListZones(ctx context.Context) ([]libdns.Zone, error) {
	return provider.ListZones(context.WithValue(ctx, client.SetActionCtxKey, client.SetActionList), &p.pLock, p.getClient())
}

// Interface guards
var (
	_ client.Config         = (*Provider)(nil)
	_ libdns.RecordGetter   = (*Provider)(nil)
	_ libdns.RecordAppender = (*Provider)(nil)
	_ libdns.RecordSetter   = (*Provider)(nil)
	_ libdns.RecordDeleter  = (*Provider)(nil)
	_ libdns.ZoneLister     = (*Provider)(nil)
)
