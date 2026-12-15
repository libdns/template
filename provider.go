package hostinger

import (
	"context"
	"io"
	"net/http"
	"os"
	"sync"

	"github.com/libdns/hostinger/client"
	"github.com/libdns/libdns"
	"github.com/pbergman/http-client-utils"
	"github.com/pbergman/libdns-provider"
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
	DebugLevel clientutils.OutputLevel `json:"debug_level"`

	// DebugOut defines the output destination for debug logs.
	// Defaults to standard output (STDOUT).
	DebugOut io.Writer `json:"-"`

	// UserAgent identifies this client so it is easily distinguishable
	// among connected agents in the API panel.
	UserAgent string `json:"user_agent"`

	// MaxAttempts sets the maximum number of attempts, including the initial
	// request, before the client fails. Defaults to 4.
	// See HTTPRetryCodes for retryable status codes.
	MaxAttempts int `json:"max_attempts"`

	// RetryCodes specifies the HTTP status codes that trigger a retry.
	// Defaults to 429, 500, and 502.
	// See: https://docs.hostinger.com/api-reference/errors#retrying
	RetryCodes []int `json:"retry_codes"`

	client Client
	lock   sync.RWMutex
	once   sync.Once
}

func (p *Provider) init() {

	if nil == p.BaseUri {
		p.BaseUri = DefaultApiBaseUri()
	}

	if nil == p.DebugOut {
		p.DebugOut = os.Stdout
	}

	if 0 == p.MaxAttempts {
		p.MaxAttempts = 4
	}

	if nil == p.RetryCodes {
		p.RetryCodes = []int{
			http.StatusTooManyRequests,
			http.StatusInternalServerError,
			http.StatusBadGateway,
		}
	}

	if "" == p.UserAgent {
		p.UserAgent = clientutils.DefaultUserAgent[Provider]()
	}
}

func (p *Provider) getClient() Client {

	p.once.Do(func() {
		p.init()
		p.client = client.NewClient(p)
	})

	return p.client
}

func (p *Provider) GetRecords(ctx context.Context, zone string) ([]libdns.Record, error) {
	return provider.GetRecords(client.WithSetAction(ctx, client.SetActionGet), &p.lock, p.getClient(), zone)
}

func (p *Provider) AppendRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	return provider.AppendRecords(client.WithSetAction(ctx, client.SetActionAppend), &p.lock, p.getClient(), zone, recs)
}

func (p *Provider) SetRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	return provider.SetRecords(client.WithSetAction(ctx, client.SetActionSet), &p.lock, p.getClient(), zone, recs)
}

func (p *Provider) DeleteRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	return provider.DeleteRecords(client.WithSetAction(ctx, client.SetActionDelete), &p.lock, p.getClient(), zone, recs)
}

func (p *Provider) ListZones(ctx context.Context) ([]libdns.Zone, error) {
	return provider.ListZones(client.WithSetAction(ctx, client.SetActionList), &p.lock, p.getClient())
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
