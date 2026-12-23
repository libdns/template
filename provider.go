// Package arabyhost implements a DNS record management client compatible with the libdns interfaces for domains
// registered through ArabyHost (https://arabyhost.com).
//
// ArabyHost serves A, AAAA, CNAME, MX and TXT records, with one fixed TTL of 5 minutes: the TTL of the records you
// send is ignored, and it is not compared when records are deleted.
//
// The domain has to use ArabyHost's DNS records. On a domain that points to other nameservers every method except
// GetRecords returns an error and changes nothing.
package arabyhost

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	domainreseller "github.com/arabyhost/domain-reseller-go"
	"github.com/libdns/libdns"
)

// ttl is what every record is served with.
const ttl = 5 * time.Minute

// Provider facilitates DNS record manipulation with ArabyHost.
type Provider struct {
	// APIKey is a key from the "Domain API" page of the ArabyHost panel. It starts with "ahdp_".
	APIKey string `json:"api_key,omitempty"`

	once    sync.Once
	client  *domainreseller.Client
	err     error
	options []domainreseller.Option

	// setting keeps two SetRecords calls apart, since each one reads the zone and writes it back.
	setting sync.Mutex
}

// GetRecords lists all the records in the zone.
func (p *Provider) GetRecords(ctx context.Context, zone string) ([]libdns.Record, error) {
	state, err := p.state(ctx, zone)
	if err != nil {
		return nil, err
	}

	return parsed(state.Records)
}

// AppendRecords adds records to the zone. It returns the records that were added. A record that is already there is
// returned and not added twice. When one of the records fails, the ones before it stay in the zone and are returned
// with the error.
func (p *Provider) AppendRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	client, err := p.connect()
	if err != nil {
		return nil, err
	}
	wanted, err := converted(records)
	if err != nil {
		return nil, err
	}

	var added []domainreseller.Record
	for _, record := range wanted {
		var kept *domainreseller.Record
		if kept, err = client.AddRecord(ctx, domain(zone), record); err != nil {
			break
		}
		if kept == nil { // it was added, and the answer did not repeat it
			kept = &record
		}
		added = append(added, *kept)
	}
	result, bad := parsed(added)

	return result, errors.Join(err, bad)
}

// SetRecords sets the records in the zone, either by updating existing records or creating new ones. It returns the
// records that were set. The zone is written once, so either all of the records are set or none.
func (p *Provider) SetRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	wanted, err := converted(records)
	if err != nil {
		return nil, libdns.AtomicErr(err)
	}
	if len(wanted) == 0 {
		return nil, nil
	}

	p.setting.Lock()
	defer p.setting.Unlock()

	state, err := p.state(ctx, zone)
	if err != nil {
		return nil, libdns.AtomicErr(err)
	}
	if !state.Active {
		return nil, libdns.AtomicErr(fmt.Errorf("%s points to other nameservers, so its records cannot be set", domain(zone)))
	}

	replaced := map[string]bool{}
	for _, record := range wanted {
		replaced[set(record)] = true
	}
	next := wanted
	for _, record := range state.Records {
		if !replaced[set(record)] {
			next = append(next, record)
		}
	}
	state, err = p.client.SetDNS(ctx, domain(zone), domainreseller.DNS{Records: next, Forward: state.Forward})
	if err != nil {
		return nil, libdns.AtomicErr(err)
	}

	var kept []domainreseller.Record
	for _, record := range state.Records {
		if replaced[set(record)] {
			kept = append(kept, record)
		}
	}

	return parsed(kept)
}

// DeleteRecords deletes the specified records from the zone. It returns the records that were deleted. ArabyHost does
// not let the last record of a zone be deleted.
func (p *Provider) DeleteRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	state, err := p.state(ctx, zone)
	if err != nil {
		return nil, err
	}

	var deleted []domainreseller.Record
	for _, record := range state.Records {
		if !matches(record, records) {
			continue
		}
		if err = p.client.RemoveRecord(ctx, domain(zone), record.ID); domainreseller.Code(err) == "record_not_found" {
			err = nil // someone else deleted it in the meantime

			continue
		}
		if err != nil {
			break
		}
		deleted = append(deleted, record)
	}
	result, bad := parsed(deleted)

	return result, errors.Join(err, bad)
}

// ListZones lists the active domains of the account that use ArabyHost's DNS records.
func (p *Provider) ListZones(ctx context.Context) ([]libdns.Zone, error) {
	client, err := p.connect()
	if err != nil {
		return nil, err
	}

	var zones []libdns.Zone
	for page, last := 1, 1; page <= last; page++ {
		domains, info, err := client.Domains(ctx, "active", page)
		if err != nil {
			return nil, err
		}
		for _, d := range domains {
			if d.DNS != nil {
				zones = append(zones, libdns.Zone{Name: d.Domain + "."})
			}
		}
		if info != nil {
			last = info.LastPage
		}
	}

	return zones, nil
}

func (p *Provider) connect() (*domainreseller.Client, error) {
	p.once.Do(func() { p.client, p.err = domainreseller.New(strings.TrimSpace(p.APIKey), p.options...) })

	return p.client, p.err
}

func (p *Provider) state(ctx context.Context, zone string) (*domainreseller.DNSState, error) {
	client, err := p.connect()
	if err != nil {
		return nil, err
	}

	return client.DNS(ctx, domain(zone))
}

func domain(zone string) string { return strings.TrimSuffix(strings.ToLower(zone), ".") }

// set names the RRset a record belongs to.
func set(record domainreseller.Record) string { return record.Type + " " + record.Host }

// matches says whether one of the records describes this one. An empty type or value matches any.
func matches(record domainreseller.Record, records []libdns.Record) bool {
	for _, wanted := range records {
		rr := wanted.RR()
		if !strings.EqualFold(name(rr.Name), record.Host) || rr.Type != "" && rr.Type != record.Type {
			continue
		}
		if rr.Data == "" {
			return true
		}
		if want, err := convert(wanted); err == nil && want.Value == record.Value && preference(want) == preference(record) {
			return true
		}
	}

	return false
}

func name(host string) string {
	if host == "" {
		return "@"
	}

	return strings.ToLower(host)
}

func preference(record domainreseller.Record) int {
	if record.Priority == nil {
		return 0
	}

	return *record.Priority
}

func converted(records []libdns.Record) ([]domainreseller.Record, error) {
	rows := make([]domainreseller.Record, 0, len(records))
	for _, record := range records {
		row, err := convert(record)
		if err != nil {
			return nil, err
		}
		rows = append(rows, row)
	}

	return rows, nil
}

// convert turns a libdns record, opaque or not, into ArabyHost's.
func convert(record libdns.Record) (domainreseller.Record, error) {
	rr := record.RR()
	typed, err := rr.Parse()
	if err != nil {
		return domainreseller.Record{}, err
	}
	row := domainreseller.Record{Type: rr.Type, Host: name(rr.Name)}
	switch r := typed.(type) {
	case libdns.Address:
		row.Value = r.IP.String()
	case libdns.CNAME:
		row.Value = target(r.Target)
	case libdns.MX:
		priority := int(r.Preference)
		row.Value, row.Priority = target(r.Target), &priority
	case libdns.TXT:
		row.Value = r.Text
	default:
		return row, fmt.Errorf("%s %q: ArabyHost serves A, AAAA, CNAME, MX and TXT records only", rr.Type, rr.Name)
	}

	return row, nil
}

func target(host string) string { return strings.TrimSuffix(strings.ToLower(host), ".") }

// parsed turns ArabyHost's records into libdns's.
func parsed(rows []domainreseller.Record) ([]libdns.Record, error) {
	records := make([]libdns.Record, 0, len(rows))
	for _, row := range rows {
		rr := libdns.RR{Name: row.Host, TTL: ttl, Type: row.Type, Data: row.Value}
		switch row.Type {
		case "CNAME":
			rr.Data += "."
		case "MX":
			rr.Data = strconv.Itoa(preference(row)) + " " + row.Value + "."
		}
		record, err := rr.Parse()
		if err != nil {
			return records, err
		}
		records = append(records, record)
	}

	return records, nil
}

// Interface guards
var (
	_ libdns.RecordGetter   = (*Provider)(nil)
	_ libdns.RecordAppender = (*Provider)(nil)
	_ libdns.RecordSetter   = (*Provider)(nil)
	_ libdns.RecordDeleter  = (*Provider)(nil)
	_ libdns.ZoneLister     = (*Provider)(nil)
)
