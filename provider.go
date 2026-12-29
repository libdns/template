// Package openprovider implements the libdns interfaces for Openprovider DNS.
package openprovider

import (
	"context"
	"fmt"
	"sync"

	"github.com/libdns/libdns"
	"github.com/libdns/openprovider/client"
	"github.com/libdns/openprovider/internal/gate"
)

// Provider facilitates DNS record manipulation with Openprovider.
type Provider struct {
	// Username is the Openprovider account username used for login.
	Username string `json:"username,omitempty"`

	// Password is the Openprovider account password used for login.
	Password string `json:"password,omitempty"`

	// IP is the source IP sent to Openprovider during login. The default is 0.0.0.0.
	IP string `json:"ip,omitempty"`

	// APIURL optionally overrides the Openprovider API endpoint.
	APIURL string `json:"api_url,omitempty"`

	// UserAgent defaults to "libdns_openprovider".
	UserAgent string `json:"user_agent,omitempty"`
	// MaxAttempts limits read and login attempts to 1-10. Zero defaults to three.
	MaxAttempts int `json:"max_attempts,omitempty"`
	// TimeoutSeconds overrides the per-attempt HTTP timeout in seconds.
	TimeoutSeconds int `json:"timeout_seconds,omitempty"`
	clientOnce     sync.Once
	apiClient      dnsClient
	gate           gate.Gate
}

// GetRecords lists all records in zone. Record names are returned relative to
// zone, as required by libdns.
func (p *Provider) GetRecords(ctx context.Context, zone string) ([]libdns.Record, error) {
	if err := p.gate.Acquire(ctx); err != nil {
		return nil, err
	}

	defer p.gate.Release()

	z, err := p.client().GetZone(ctx, zone)
	if err != nil {
		return nil, fmt.Errorf("get records for zone %q: %w", zone, err)
	}

	return fromAPIRecords(z.Name, z.Records)
}

// ListZones returns all DNS zones available to the Openprovider account.
func (p *Provider) ListZones(ctx context.Context) ([]libdns.Zone, error) {
	if err := p.gate.Acquire(ctx); err != nil {
		return nil, err
	}

	defer p.gate.Release()

	zones, err := p.client().ListZones(ctx)
	if err != nil {
		return nil, fmt.Errorf("list zones: %w", err)
	}

	result := make([]libdns.Zone, 0, len(zones))
	for _, zone := range zones {
		result = append(result, libdns.Zone{Name: zone.Name})
	}

	return result, nil
}

// AppendRecords adds records to zone without changing existing records.
func (p *Provider) AppendRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	if err := p.gate.Acquire(ctx); err != nil {
		return nil, err
	}

	defer p.gate.Release()

	apiRecords, err := toAPIRecords(zone, records)
	if err != nil {
		return nil, fmt.Errorf("prepare records for zone %q: %w", zone, err)
	}

	if len(apiRecords) == 0 {
		return []libdns.Record{}, nil
	}

	result, err := fromAPIRecords(zone, apiRecords)
	if err != nil {
		return nil, err
	}

	if err := p.client().UpdateRecords(ctx, zone, client.RecordUpdates{Add: apiRecords}); err != nil {
		return nil, fmt.Errorf("append records to zone %q: %w", zone, err)
	}

	return result, nil
}

// SetRecords replaces the RRsets identified by records, leaving other RRsets
// untouched.
func (p *Provider) SetRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	if err := p.gate.Acquire(ctx); err != nil {
		return nil, err
	}

	defer p.gate.Release()

	current, err := p.client().GetZone(ctx, zone)
	if err != nil {
		return nil, fmt.Errorf("read records for zone %q: %w", zone, err)
	}

	requested, err := toAPIRecords(zone, records)
	if err != nil {
		return nil, fmt.Errorf("prepare records for zone %q: %w", zone, err)
	}

	changes := reconcile(current.Records, requested)
	result, err := fromAPIRecords(zone, requested)
	if err != nil {
		return nil, err
	}

	if err := p.client().UpdateRecords(ctx, zone, changes); err != nil {
		return nil, fmt.Errorf("set records in zone %q: %w", zone, err)
	}

	return result, nil
}

// DeleteRecords deletes records matching libdns's wildcard field semantics.
func (p *Provider) DeleteRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	if err := p.gate.Acquire(ctx); err != nil {
		return nil, err
	}

	defer p.gate.Release()

	current, err := p.client().GetZone(ctx, zone)
	if err != nil {
		return nil, fmt.Errorf("read records for zone %q: %w", zone, err)
	}

	wanted, err := deleteFilters(zone, records)
	if err != nil {
		return nil, err
	}

	var remove []client.APIRecord
	for _, old := range current.Records {
		for _, want := range wanted {
			if matchesDelete(old, want) {
				remove = append(remove, old)
				break
			}
		}
	}

	result, err := fromAPIRecords(zone, remove)
	if err != nil {
		return nil, err
	}

	if err := p.client().UpdateRecords(ctx, zone, client.RecordUpdates{Remove: remove}); err != nil {
		return nil, fmt.Errorf("delete records from zone %q: %w", zone, err)
	}

	return result, nil
}

var (
	_ libdns.RecordGetter   = (*Provider)(nil)
	_ libdns.RecordAppender = (*Provider)(nil)
	_ libdns.RecordSetter   = (*Provider)(nil)
	_ libdns.RecordDeleter  = (*Provider)(nil)
	_ libdns.ZoneLister     = (*Provider)(nil)
)
