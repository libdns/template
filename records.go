package muumuu

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/libdns/libdns"
)

// GetRecords returns all records of the zone. SOA is not included because the API does not return it.
func (p *Provider) GetRecords(ctx context.Context, zone string) ([]libdns.Record, error) {
	c, err := p.api()
	if err != nil {
		return nil, err
	}
	zone, err = normalizeZone(zone)
	if err != nil {
		return nil, err
	}
	id, err := p.domainID(ctx, c, zone)
	if err != nil {
		return nil, err
	}
	all, err := p.listRecords(ctx, c, zone, id)
	if err != nil {
		return nil, err
	}
	recs := make([]libdns.Record, 0, len(all))
	for _, r := range all {
		recs = append(recs, toRecord(zone, r))
	}
	return recs, nil
}

// AppendRecords creates a record for every input and never changes existing
// records.
//
// If a record with the same name, type and value already exists (409), the
// matching existing record is looked up in the list and returned instead. It
// always returns exactly one record per input. If it fails midway, records
// already created are kept, and the results so far are returned with the error.
func (p *Provider) AppendRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	c, err := p.api()
	if err != nil {
		return nil, err
	}
	zone, err = normalizeZone(zone)
	if err != nil {
		return nil, err
	}
	specs, err := newWriteSpecs(zone, recs)
	if err != nil {
		return nil, err
	}
	if len(specs) == 0 {
		return nil, nil
	}
	id, err := p.domainID(ctx, c, zone)
	if err != nil {
		return nil, err
	}

	unlock, err := p.lockZone(ctx, zone)
	if err != nil {
		return nil, err
	}
	defer unlock()
	out := make([]libdns.Record, 0, len(specs))
	for _, s := range specs {
		r, err := p.create(ctx, c, zone, id, s)
		if err != nil {
			return out, err
		}
		out = append(out, toRecord(zone, r))
	}
	return out, nil
}

// SetRecords makes the records of every (name, type) pair in the input match
// the input values exactly.
//
// It adds values that are in the input but not in the zone, and deletes values
// that are in the zone but not in the input. Records that already have the
// same value are left alone, and pairs absent from the input are not touched.
// Additions come before deletions. CNAME and ALIAS allow only one value per
// name, so an existing single record is rewritten with PATCH.
//
// The operation is not atomic: if it fails midway, the state of the zone is
// undefined. The result is the final records for each input pair.
func (p *Provider) SetRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	c, err := p.api()
	if err != nil {
		return nil, err
	}
	zone, err = normalizeZone(zone)
	if err != nil {
		return nil, err
	}
	specs, err := newWriteSpecs(zone, recs)
	if err != nil {
		return nil, err
	}
	groups, err := groupSpecs(specs)
	if err != nil {
		return nil, err
	}
	if len(groups) == 0 {
		return nil, nil
	}
	id, err := p.domainID(ctx, c, zone)
	if err != nil {
		return nil, err
	}

	unlock, err := p.lockZone(ctx, zone)
	if err != nil {
		return nil, err
	}
	defer unlock()
	existing, err := p.listRecords(ctx, c, zone, id)
	if err != nil {
		return nil, err
	}

	var out []libdns.Record
	for _, g := range groups {
		var current []dnsRecord
		for _, r := range existing {
			if absoluteKey(r.FQDN) == g.nameKey && strings.EqualFold(r.Type, g.typ) {
				current = append(current, r)
			}
		}
		set, err := p.setGroup(ctx, c, zone, id, g, current)
		for _, r := range set {
			out = append(out, toRecord(zone, r))
		}
		if err != nil {
			return out, err
		}
	}
	return out, nil
}

// DeleteRecords deletes the records that match the input and returns those it
// actually deleted.
//
// A record is deleted, by its record ID, when its name matches and its type
// and value match. An empty type or value in the input is not part of the
// condition, so an input with both empty targets every record of that name
// (the libdns contract). The name is required. The TTL is always 3600 seconds
// and is not compared. Inputs that match nothing are ignored.
func (p *Provider) DeleteRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	c, err := p.api()
	if err != nil {
		return nil, err
	}
	zone, err = normalizeZone(zone)
	if err != nil {
		return nil, err
	}
	specs := make([]deleteSpec, 0, len(recs))
	for _, rec := range recs {
		s, err := newDeleteSpec(zone, rec)
		if err != nil {
			return nil, err
		}
		specs = append(specs, s)
	}
	if len(specs) == 0 {
		return nil, nil
	}
	id, err := p.domainID(ctx, c, zone)
	if err != nil {
		return nil, err
	}

	unlock, err := p.lockZone(ctx, zone)
	if err != nil {
		return nil, err
	}
	defer unlock()
	existing, err := p.listRecords(ctx, c, zone, id)
	if err != nil {
		return nil, err
	}

	var out []libdns.Record
	done := make(map[int64]bool)
	for _, s := range specs {
		for _, r := range existing {
			if done[r.ID] || !s.matches(r) {
				continue
			}
			done[r.ID] = true
			if err := p.remove(ctx, c, id, r.ID); err != nil {
				return out, err
			}
			out = append(out, toRecord(zone, r))
		}
	}
	return out, nil
}

// newWriteSpecs converts every input for writing. If any input cannot be
// written, it returns an error before the API is called.
func newWriteSpecs(zone string, recs []libdns.Record) ([]writeSpec, error) {
	specs := make([]writeSpec, 0, len(recs))
	for _, rec := range recs {
		s, err := newWriteSpec(zone, rec)
		if err != nil {
			return nil, err
		}
		specs = append(specs, s)
	}
	return specs, nil
}

// specGroup collects the SetRecords inputs that share the same (name, type) pair.
type specGroup struct {
	nameKey string
	typ     string
	specs   []writeSpec // Inputs with duplicate values removed.
}

// groupSpecs groups the inputs by (name, type), keeping the order of first
// appearance. CNAME and ALIAS allow only one value per name, so two or more
// distinct values are an error.
func groupSpecs(specs []writeSpec) ([]*specGroup, error) {
	var groups []*specGroup
	index := make(map[string]*specGroup)
	for _, s := range specs {
		key := s.nameKey + "\x00" + s.typ
		g, ok := index[key]
		if !ok {
			g = &specGroup{nameKey: s.nameKey, typ: s.typ}
			index[key] = g
			groups = append(groups, g)
		}
		dup := false
		for _, e := range g.specs {
			if e.canon == s.canon {
				dup = true
				break
			}
		}
		if !dup {
			g.specs = append(g.specs, s)
		}
	}
	for _, g := range groups {
		if isSingleValueType(g.typ) && len(g.specs) > 1 {
			return nil, fmt.Errorf("muumuu: %s allows only one value per name, but %d values were given for %q", g.typ, len(g.specs), g.nameKey)
		}
	}
	return groups, nil
}

// isSingleValueType reports whether the type allows only one value per name.
func isSingleValueType(typ string) bool {
	return typ == "CNAME" || typ == "ALIAS"
}

// setGroup makes one (name, type) pair hold exactly the input values. It
// returns the final records of the pair, or the results so far if it fails
// midway.
func (p *Provider) setGroup(ctx context.Context, c *client, zone, id string, g *specGroup, current []dnsRecord) ([]dnsRecord, error) {
	if isSingleValueType(g.typ) {
		return p.setSingle(ctx, c, zone, id, g.specs[0], current)
	}

	// Existing records with the same (value, priority) as an input are kept as they are.
	result := make([]dnsRecord, len(g.specs))
	done := make([]bool, len(g.specs))
	keep := make(map[int64]bool)
	for i, s := range g.specs {
		if r, ok := findMatch(s, current); ok {
			keep[r.ID] = true
			result[i], done[i] = r, true
		}
	}
	// Add first, so that the name never becomes empty even if a later step fails.
	for i, s := range g.specs {
		if done[i] {
			continue
		}
		// The API rejects a POST of an MX with the same target and only a
		// different priority (409). If such an MX exists, rewrite its priority
		// with PATCH instead of posting.
		if r, ok := findSameMXTarget(s, current, keep); ok {
			keep[r.ID] = true
			u, err := c.updateDNSRecord(ctx, id, r.ID, updateRecordInput{Priority: s.priority})
			if err != nil {
				return compact(result, done), p.wrap("update record", err)
			}
			result[i], done[i] = *u, true
			continue
		}
		r, err := p.createRecord(ctx, c, zone, id, s)
		if err != nil {
			return compact(result, done), err
		}
		result[i], done[i] = r, true
	}
	// Delete afterwards.
	for _, r := range current {
		if keep[r.ID] {
			continue
		}
		if err := p.remove(ctx, c, id, r.ID); err != nil {
			return result, err
		}
	}
	return result, nil
}

// findSameMXTarget looks, among the existing MX records not yet marked to keep, for one with the same target as the input.
func findSameMXTarget(s writeSpec, records []dnsRecord, keep map[int64]bool) (dnsRecord, bool) {
	for _, r := range records {
		if !keep[r.ID] && s.sameMXTarget(r) {
			return r, true
		}
	}
	return dnsRecord{}, false
}

// compact collects, in order, only the records that have been processed.
func compact(records []dnsRecord, done []bool) []dnsRecord {
	var out []dnsRecord
	for i, r := range records {
		if done[i] {
			out = append(out, r)
		}
	}
	return out
}

// setSingle makes a CNAME or ALIAS name hold exactly the one input value. It
// POSTs if nothing exists and rewrites the existing record with PATCH if its
// value differs. In the abnormal case of several existing records, it keeps the
// one with the input value if there is one, otherwise rewrites the first, and
// deletes the rest.
func (p *Provider) setSingle(ctx context.Context, c *client, zone, id string, s writeSpec, current []dnsRecord) ([]dnsRecord, error) {
	keep, found := findMatch(s, current)
	var result []dnsRecord
	switch {
	case found:
		result = []dnsRecord{keep}
	case len(current) == 0:
		r, err := p.createRecord(ctx, c, zone, id, s)
		if err != nil {
			return nil, err
		}
		return []dnsRecord{r}, nil
	default:
		keep = current[0]
		r, err := c.updateDNSRecord(ctx, id, keep.ID, updateRecordInput{Value: &s.value})
		if err != nil {
			return nil, p.wrap("update record", err)
		}
		result = []dnsRecord{*r}
	}
	for _, r := range current {
		if r.ID == keep.ID {
			continue
		}
		if err := p.remove(ctx, c, id, r.ID); err != nil {
			return result, err
		}
	}
	return result, nil
}

// findMatch looks among existing records for one with the same (name, type, value) as the input.
func findMatch(s writeSpec, records []dnsRecord) (dnsRecord, bool) {
	for _, r := range records {
		if s.matches(r) {
			return r, true
		}
	}
	return dnsRecord{}, false
}

// listRecords fetches all records of a domain by walking through the pages.
func (p *Provider) listRecords(ctx context.Context, c *client, zone, id string) ([]dnsRecord, error) {
	var all []dnsRecord
	for page := 1; page <= maxPages; page++ {
		recs, meta, err := c.getDNSRecords(ctx, id, page, pageSize)
		if err != nil {
			if isStatus(err, http.StatusNotFound) {
				p.dropDomainID(zone)
			}
			return nil, p.wrap("list records", err)
		}
		all = append(all, recs...)
		if pageDone(len(recs), len(all), meta.Total) {
			break
		}
	}
	return all, nil
}

// createRecord creates one record. It does not send a TTL (the API fixes it at
// 3600 seconds). On a 404 it discards the cached domain ID.
func (p *Provider) createRecord(ctx context.Context, c *client, zone, id string, s writeSpec) (dnsRecord, error) {
	r, err := c.createDNSRecord(ctx, id, createRecordInput{
		FQDN:     s.fqdn,
		Type:     s.typ,
		Value:    s.value,
		Priority: s.priority,
	})
	if err != nil {
		if isStatus(err, http.StatusNotFound) {
			p.dropDomainID(zone)
		}
		return dnsRecord{}, p.wrap("create record", err)
	}
	return *r, nil
}

// create creates one record for AppendRecords. On a 409 (the same name, type
// and value already exist), it returns the matching existing record from the list.
func (p *Provider) create(ctx context.Context, c *client, zone, id string, s writeSpec) (dnsRecord, error) {
	r, err := p.createRecord(ctx, c, zone, id, s)
	if err == nil || !isStatus(err, http.StatusConflict) {
		return r, err
	}
	existing, lerr := p.listRecords(ctx, c, zone, id)
	if lerr != nil {
		return dnsRecord{}, lerr
	}
	if r, ok := findMatch(s, existing); ok {
		return r, nil
	}
	for _, r := range existing {
		if s.sameMXTarget(r) {
			return dnsRecord{}, fmt.Errorf("muumuu: the API cannot hold MX records with the same name and target but different priorities (existing priority %s, requested %d); use SetRecords to change the priority: %w",
				priorityString(r.Priority), *s.priority, err)
		}
	}
	return dnsRecord{}, err
}

// priorityString formats an MX priority for display.
func priorityString(p *int) string {
	if p == nil {
		return "none"
	}
	return strconv.Itoa(*p)
}

// remove deletes one record. A 404 (someone else deleted it first) counts as
// deleted and is not an error.
func (p *Provider) remove(ctx context.Context, c *client, id string, recordID int64) error {
	err := c.deleteDNSRecord(ctx, id, recordID)
	if err != nil && !isStatus(err, http.StatusNotFound) {
		return p.wrap("delete record", err)
	}
	return nil
}
