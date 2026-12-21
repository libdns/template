// Package netsite implements a DNS record management client compatible with
// the libdns interfaces for netsite.dk, using the Netsite API
// (https://api.netsite.app).
package netsite

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/libdns/libdns"
)

// Provider facilitates DNS record manipulation with netsite.dk.
type Provider struct {
	// APIToken is an API key ("nsk_...") created on netsite.app under
	// Account > API keys. For ACME DNS-01 challenges only, a key with the
	// "Certificate renewal" permission is enough; other record changes
	// need "Manage".
	APIToken string `json:"api_token,omitempty"`

	// BaseURL overrides the API endpoint. Optional; mostly useful for tests.
	BaseURL string `json:"base_url,omitempty"`

	// HTTPClient is used for API requests. Optional; defaults to a client
	// with a 30 second timeout.
	HTTPClient *http.Client `json:"-"`

	// UserAgent is sent as the User-Agent header. Optional; defaults to
	// "libdns-netsite (+https://github.com/libdns/netsite)".
	UserAgent string `json:"user_agent,omitempty"`
}

// GetRecords lists all the records in the zone. Netsite's URL redirects are
// returned as libdns.RR with Type "URL".
func (p *Provider) GetRecords(ctx context.Context, zone string) ([]libdns.Record, error) {
	c, err := p.client()
	if err != nil {
		return nil, err
	}
	z, err := c.getZone(ctx, apiDomain(zone))
	if err != nil {
		return nil, err
	}
	recs := make([]libdns.Record, 0, len(z.Records))
	for _, ar := range z.Records {
		recs = append(recs, toLibdns(ar))
	}
	return recs, nil
}

// AppendRecords adds records to the zone. It returns the records that were
// added. A record that already exists is not an error: it is returned too.
//
// Note that Netsite keeps one TTL per record set (name and type): a record
// appended with a TTL changes the TTL of the other records of its set.
func (p *Provider) AppendRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	if len(records) == 0 {
		return nil, nil // nothing to do; don't spend a write request
	}
	c, err := p.client()
	if err != nil {
		return nil, err
	}
	ops, err := createOps(records)
	if err != nil {
		return nil, err
	}

	outcomes, err := c.batch(ctx, apiDomain(zone), apiBatchRequest{Operations: ops})
	done, err := batchResult(ops, outcomes, err)
	return pick(canonical(records), done), err
}

// SetRecords makes sure that, for every (name, type) pair in the input, the
// zone contains exactly the given records. Other records are not touched.
//
// It is done in one batch request. If the zone changed after it was read, the
// API refuses the whole batch and the returned error wraps an [*Error] with
// Code "DNS_ZONE_CHANGED": nothing was written, and it is safe to call again.
// On any other error some of the changes may have been applied, since a batch
// is not atomic.
func (p *Provider) SetRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	if len(records) == 0 {
		return nil, nil // no record sets named, so nothing to change
	}
	c, err := p.client()
	if err != nil {
		return nil, err
	}
	creates, err := createOps(records)
	if err != nil {
		return nil, err
	}
	wanted := canonical(records)
	domain := apiDomain(zone)

	z, err := c.getZone(ctx, domain)
	if err != nil {
		return nil, err
	}

	// Delete records of the input's (name, type) sets that are not wanted.
	// Wanted records are always sent as create: the API skips those that
	// already exist, and updates the TTL of those whose TTL differs.
	var ops []apiBatchOp
	for _, ar := range z.Records {
		ex := toLibdns(ar).RR()
		inSet, isWanted := false, false
		for _, w := range wanted {
			if sameName(ex, w) && ex.Type == w.Type {
				inSet = true
				isWanted = isWanted || sameData(ex, w)
			}
		}
		if inSet && !isWanted {
			ops = append(ops, apiBatchOp{Action: "delete", ID: ar.ID})
		}
	}
	ops = append(ops, creates...)

	outcomes, err := c.batch(ctx, domain, apiBatchRequest{Operations: ops, ExpectedSerial: z.Serial})
	done, err := batchResult(ops, outcomes, err)
	// The creates are the last len(creates) operations.
	return pick(wanted, done[len(ops)-len(creates):]), err
}

// DeleteRecords deletes the given records from the zone if they exist. A
// record's Type, TTL and Data may be left empty to match any value; Name is
// always required. It returns the records that were deleted.
//
// Like SetRecords, it fails with "DNS_ZONE_CHANGED" if the zone changed after
// it was read.
func (p *Provider) DeleteRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	if len(records) == 0 {
		return nil, nil
	}
	c, err := p.client()
	if err != nil {
		return nil, err
	}
	domain := apiDomain(zone)

	// Normalize the input once, so that e.g. an MX given as a generic
	// libdns.RR compares equal to the zone's typed record.
	match := make([]libdns.RR, len(records))
	for i, rec := range records {
		match[i] = rec.RR()
		if match[i].Name == "" {
			return nil, errEmptyName(match[i])
		}
		if match[i].Data != "" {
			match[i] = canonical([]libdns.Record{rec})[0]
		}
	}

	z, err := c.getZone(ctx, domain)
	if err != nil {
		return nil, err
	}

	var ops []apiBatchOp
	var candidates []libdns.RR
	for _, ar := range z.Records {
		ex := toLibdns(ar).RR()
		for _, m := range match {
			if matchesForDelete(ex, m) {
				ops = append(ops, apiBatchOp{Action: "delete", ID: ar.ID})
				candidates = append(candidates, ex)
				break
			}
		}
	}
	if len(ops) == 0 {
		return nil, nil
	}

	outcomes, err := c.batch(ctx, domain, apiBatchRequest{Operations: ops, ExpectedSerial: z.Serial})
	done, err := batchResult(ops, outcomes, err)
	return pick(candidates, done), err
}

// ListZones lists the zones (domains) the API key can reach.
func (p *Provider) ListZones(ctx context.Context) ([]libdns.Zone, error) {
	c, err := p.client()
	if err != nil {
		return nil, err
	}
	zones, err := c.listZones(ctx)
	if err != nil {
		return nil, err
	}
	result := make([]libdns.Zone, 0, len(zones))
	for _, z := range zones {
		result = append(result, libdns.Zone{Name: z.Domain + "."})
	}
	return result, nil
}

// client builds an API client from the provider's configuration.
func (p *Provider) client() (*client, error) {
	if p.APIToken == "" {
		return nil, errors.New("netsite: APIToken is required")
	}
	baseURL := p.BaseURL
	if baseURL == "" {
		baseURL = defaultBaseURL
	}
	httpClient := p.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	ua := p.UserAgent
	if ua == "" {
		ua = defaultUserAgent
	}
	return &client{baseURL: baseURL, token: p.APIToken, httpClient: httpClient, userAgent: ua}, nil
}

// createOps converts records to batch create operations.
func createOps(records []libdns.Record) ([]apiBatchOp, error) {
	ops := make([]apiBatchOp, 0, len(records))
	for _, rec := range records {
		op, err := fromLibdns(rec)
		if err != nil {
			return nil, err
		}
		ops = append(ops, op)
	}
	return ops, nil
}

// canonical returns records the way the zone will hold them: converted to
// the API's form and back. This makes input records comparable to records
// read from the zone (trailing dots, lowercase host names, quoting).
//
// A record that fromLibdns cannot convert is returned unchanged. Callers
// have either validated the records already (createOps), or only compare
// them, where an unconvertible record simply matches nothing in the zone.
func canonical(records []libdns.Record) []libdns.RR {
	out := make([]libdns.RR, len(records))
	for i, rec := range records {
		op, err := fromLibdns(rec)
		if err != nil {
			out[i] = rec.RR()
			continue
		}
		ar := apiRecord{Host: op.Host, Type: op.Type, Value: op.Value, TTLSeconds: op.TTLSeconds, Priority: op.Priority}
		out[i] = toLibdns(ar).RR()
	}
	return out
}

// batchResult combines the error of a batch request with its outcome rows.
// When the API answered an error, it stays in the returned error (wrapped
// with %w), so callers can still get the *Error and its request id.
func batchResult(ops []apiBatchOp, outcomes []apiBatchOutcome, batchErr error) ([]bool, error) {
	if batchErr != nil && len(outcomes) == 0 {
		// Refused as a whole (or not sent): there are no rows to read.
		return make([]bool, len(ops)), batchErr
	}
	done, rowsErr := checkOutcomes(ops, outcomes)
	switch {
	case batchErr != nil && rowsErr != nil:
		return done, fmt.Errorf("%w; %w", batchErr, rowsErr)
	case batchErr != nil:
		return done, batchErr
	default:
		return done, rowsErr
	}
}

// checkOutcomes reads the outcome rows of a batch, one per operation and in
// the same order. It reports per operation whether it took effect (applied,
// or skipped because the zone already was as asked), and returns an error
// describing every operation that did not.
func checkOutcomes(ops []apiBatchOp, outcomes []apiBatchOutcome) ([]bool, error) {
	done := make([]bool, len(ops))
	if len(outcomes) != len(ops) {
		return done, fmt.Errorf("netsite: batch answered %d outcomes for %d operations", len(outcomes), len(ops))
	}

	var problems []string
	for i, o := range outcomes {
		switch o.Outcome {
		case "applied", "skipped":
			done[i] = true
		case "failed":
			msg := "failed"
			if o.Error != nil {
				msg = o.Error.Code + ": " + o.Error.Message
			}
			problems = append(problems, fmt.Sprintf("%s %s: %s", ops[i].Action, describe(ops[i]), msg))
		default: // unknown, or a value added to the API later
			problems = append(problems, fmt.Sprintf("%s %s: outcome %q, the zone may or may not have changed", ops[i].Action, describe(ops[i]), o.Outcome))
		}
	}
	if len(problems) > 0 {
		return done, fmt.Errorf("netsite: %d of %d operations did not succeed: %s", len(problems), len(ops), strings.Join(problems, "; "))
	}
	return done, nil
}

func describe(op apiBatchOp) string {
	if op.ID != "" {
		return op.ID
	}
	return fmt.Sprintf("%s %s %q", op.Type, op.Host, op.Value)
}

// pick returns the records whose done flag is set, as typed libdns records.
func pick(rrs []libdns.RR, done []bool) []libdns.Record {
	var out []libdns.Record
	for i, rr := range rrs {
		if i < len(done) && done[i] {
			if parsed, err := rr.Parse(); err == nil {
				out = append(out, parsed)
			} else {
				out = append(out, rr)
			}
		}
	}
	return out
}

func sameName(a, b libdns.RR) bool {
	return strings.EqualFold(apiHost(a.Name), apiHost(b.Name))
}

// sameData compares record data. Host names are case-insensitive; TXT and
// CAA values keep their case.
func sameData(a, b libdns.RR) bool {
	switch a.Type {
	case "TXT", "CAA":
		return a.Data == b.Data
	default:
		return strings.EqualFold(a.Data, b.Data)
	}
}

// matchesForDelete implements the DeleteRecords matching rules: name must
// match; type, TTL and data match only if they are set in the input.
func matchesForDelete(ex, in libdns.RR) bool {
	if !sameName(ex, in) {
		return false
	}
	if in.Type != "" && !strings.EqualFold(ex.Type, in.Type) {
		return false
	}
	if in.TTL != 0 && ex.TTL != time.Duration(apiTTL(in.TTL))*time.Second {
		return false
	}
	if in.Data != "" && !sameData(ex, in) {
		return false
	}
	return true
}

// Interface guards: compilation fails if Provider stops satisfying these.
var (
	_ libdns.RecordGetter   = (*Provider)(nil)
	_ libdns.RecordAppender = (*Provider)(nil)
	_ libdns.RecordSetter   = (*Provider)(nil)
	_ libdns.RecordDeleter  = (*Provider)(nil)
	_ libdns.ZoneLister     = (*Provider)(nil)
)
