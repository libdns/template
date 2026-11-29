// Package noderings implements a DNS record management client compatible
// with the libdns interfaces for NodeRings DNS (https://noderings.com).
//
// NodeRings stores records as record sets: all records with the same name and
// type share one TTL and are written together. AppendRecords, SetRecords and
// DeleteRecords therefore read the affected record sets, change them and write
// them back. Calls on one Provider are serialized so concurrent changes to the
// same record set (for example the two TXT values of a wildcard certificate)
// cannot overwrite each other. Changes are not atomic across record sets: if a
// call fails, record sets written before the failure keep their new contents.
//
// DNSSEC records are managed by NodeRings and are not returned by the API.
package noderings

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/libdns/libdns"
)

// Environment variables used when the matching Provider field is empty.
const (
	EnvAPIToken       = "NODERINGS_API_TOKEN"
	EnvOrganizationID = "NODERINGS_ORGANIZATION_ID"
	EnvAPIURL         = "NODERINGS_API_URL"
)

// DefaultAPIURL is the NodeRings API used when BaseURL is empty.
const DefaultAPIURL = "https://api.noderings.com"

// Provider facilitates DNS record manipulation with NodeRings DNS.
type Provider struct {
	// APIToken is a NodeRings user API token or service account token.
	// Defaults to $NODERINGS_API_TOKEN.
	APIToken string `json:"api_token,omitempty"`

	// OrganizationID selects the organization when the token belongs to more
	// than one. Defaults to $NODERINGS_ORGANIZATION_ID.
	OrganizationID string `json:"organization_id,omitempty"`

	// BaseURL of the NodeRings API. Defaults to $NODERINGS_API_URL, then
	// https://api.noderings.com.
	BaseURL string `json:"base_url,omitempty"`

	// HTTPClient used for API calls. Defaults to a client with a 30s timeout.
	HTTPClient *http.Client `json:"-"`

	mu      sync.Mutex // serializes record set changes
	cacheMu sync.Mutex
	zoneIDs map[string]string
}

// GetRecords lists all the records in the zone.
func (p *Provider) GetRecords(ctx context.Context, zone string) ([]libdns.Record, error) {
	c := p.client()
	zoneID, err := p.zoneID(ctx, c, zone)
	if err != nil {
		return nil, err
	}
	sets, err := c.listRecordSets(ctx, zoneID, "", "")
	if err != nil {
		return nil, err
	}
	var out []libdns.Record
	for _, s := range sets {
		recs, err := s.records()
		if err != nil {
			return nil, err
		}
		out = append(out, recs...)
	}
	return out, nil
}

// AppendRecords adds records to the zone. It returns the records that were added.
// Records that already exist are left as they are and not returned. A record
// set that already exists keeps its TTL.
func (p *Provider) AppendRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	c := p.client()
	zoneID, err := p.zoneID(ctx, c, zone)
	if err != nil {
		return nil, err
	}
	groups, err := groupRecords(records)
	if err != nil {
		return nil, err
	}
	keys := make([]setKey, 0, len(groups))
	for _, g := range groups {
		keys = append(keys, setKey{g.name, g.typ})
	}
	current, err := c.loadRecordSets(ctx, zoneID, keys)
	if err != nil {
		return nil, err
	}
	existing := map[setKey]recordSet{}
	for _, s := range current {
		existing[setKey{s.Name, s.Type}] = s
	}
	var added []libdns.Record
	for _, g := range groups {
		set, ok := existing[setKey{g.name, g.typ}]
		if !ok {
			set = recordSet{Name: g.name, Type: g.typ, TTL: g.ttl}
		}
		var newRecs []libdns.Record
		for i, data := range g.data {
			if set.contains(data) {
				continue
			}
			set.RData = append(set.RData, data)
			newRecs = append(newRecs, g.records[i])
		}
		if len(newRecs) == 0 {
			continue
		}
		if err := c.putRecordSet(ctx, zoneID, set); err != nil {
			return added, err
		}
		for _, r := range newRecs {
			added = append(added, withTTL(r, set.TTL))
		}
	}
	return added, nil
}

// SetRecords sets the records in the zone, either by updating existing records
// or creating new ones. For each (name, type) in the input, the input records
// become the only records of that set. All input records with the same name
// and type must have the same TTL. It returns the records that were set.
func (p *Provider) SetRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	c := p.client()
	zoneID, err := p.zoneID(ctx, c, zone)
	if err != nil {
		return nil, err
	}
	groups, err := groupRecords(records)
	if err != nil {
		return nil, err
	}
	var set []libdns.Record
	for _, g := range groups {
		if g.mixedTTL {
			return set, fmt.Errorf("noderings: records %s %s have different TTLs; a record set has one TTL", g.name, g.typ)
		}
		rs := recordSet{Name: g.name, Type: g.typ, TTL: g.ttl}
		for _, data := range g.data {
			if !rs.contains(data) {
				rs.RData = append(rs.RData, data)
			}
		}
		if err := c.putRecordSet(ctx, zoneID, rs); err != nil {
			return set, err
		}
		set = append(set, g.records...)
	}
	return set, nil
}

// DeleteRecords deletes the specified records from the zone. It returns the
// records that were deleted. Type, TTL and value may be left empty to match any.
func (p *Provider) DeleteRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	c := p.client()
	zoneID, err := p.zoneID(ctx, c, zone)
	if err != nil {
		return nil, err
	}

	keys := make([]setKey, 0, len(records))
	for _, r := range records {
		rr := r.RR()
		name := normalizeName(rr.Name)
		if name == "" {
			return nil, fmt.Errorf("noderings: DeleteRecords needs a record name")
		}
		keys = append(keys, setKey{name, strings.ToUpper(rr.Type)})
	}
	current, err := c.loadRecordSets(ctx, zoneID, keys)
	if err != nil {
		return nil, err
	}

	var deleted []libdns.Record
	sets := map[setKey]*recordSet{}
	var order []setKey
	for i, r := range records {
		rr := r.RR()
		for _, cand := range current {
			if cand.Name != keys[i].name || (keys[i].typ != "" && cand.Type != keys[i].typ) {
				continue
			}
			k := setKey{cand.Name, cand.Type}
			cur, seen := sets[k]
			if !seen {
				cp := cand
				cp.RData = append([]string(nil), cand.RData...)
				cur = &cp
				sets[k] = cur
				order = append(order, k)
			}
			if rr.TTL != 0 && apiTTL(rr.TTL) != cur.TTL {
				continue
			}
			var want string
			if rr.Data != "" {
				want, err = toRData(cur.Type, rr.Data)
				if err != nil {
					return deleted, err
				}
			}
			kept := cur.RData[:0:0]
			for _, data := range cur.RData {
				if want != "" && !sameRData(cur.Type, data, want) {
					kept = append(kept, data)
					continue
				}
				rec, err := recordFrom(cur.Name, cur.Type, cur.TTL, data)
				if err != nil {
					return deleted, err
				}
				deleted = append(deleted, rec)
			}
			cur.RData = kept
		}
	}
	for _, k := range order {
		s := sets[k]
		var err error
		if len(s.RData) == 0 {
			err = c.deleteRecordSet(ctx, zoneID, s.Name, s.Type)
		} else {
			err = c.putRecordSet(ctx, zoneID, *s)
		}
		if err != nil {
			return deleted, err
		}
	}
	return deleted, nil
}

// ListZones lists the zones the token can manage.
func (p *Provider) ListZones(ctx context.Context) ([]libdns.Zone, error) {
	zones, err := p.client().listZones(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]libdns.Zone, 0, len(zones))
	for _, z := range zones {
		out = append(out, libdns.Zone{Name: z.Name + "."})
	}
	return out, nil
}

func (p *Provider) client() *client {
	token := p.APIToken
	if token == "" {
		token = os.Getenv(EnvAPIToken)
	}
	org := p.OrganizationID
	if org == "" {
		org = os.Getenv(EnvOrganizationID)
	}
	base := p.BaseURL
	if base == "" {
		base = os.Getenv(EnvAPIURL)
	}
	if base == "" {
		base = DefaultAPIURL
	}
	hc := p.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	return &client{baseURL: strings.TrimRight(base, "/"), token: token, organizationID: org, http: hc}
}

// zoneID resolves a zone name to its id, caching the answer.
func (p *Provider) zoneID(ctx context.Context, c *client, zone string) (string, error) {
	name := strings.ToLower(strings.TrimSuffix(zone, "."))
	if name == "" {
		return "", fmt.Errorf("noderings: zone name is empty")
	}
	if id := p.cachedZoneID(name); id != "" {
		return id, nil
	}
	zones, err := c.listZones(ctx)
	if err != nil {
		return "", err
	}
	for _, z := range zones {
		if strings.EqualFold(z.Name, name) {
			p.cacheZoneID(name, z.ID)
			return z.ID, nil
		}
	}
	return "", fmt.Errorf("noderings: zone %q not found (check the token's organization)", name)
}

func (p *Provider) cachedZoneID(name string) string {
	p.cacheMu.Lock()
	defer p.cacheMu.Unlock()
	return p.zoneIDs[name]
}

func (p *Provider) cacheZoneID(name, id string) {
	p.cacheMu.Lock()
	defer p.cacheMu.Unlock()
	if p.zoneIDs == nil {
		p.zoneIDs = map[string]string{}
	}
	p.zoneIDs[name] = id
}

// Interface guards
var (
	_ libdns.RecordGetter   = (*Provider)(nil)
	_ libdns.RecordAppender = (*Provider)(nil)
	_ libdns.RecordSetter   = (*Provider)(nil)
	_ libdns.RecordDeleter  = (*Provider)(nil)
	_ libdns.ZoneLister     = (*Provider)(nil)
)
