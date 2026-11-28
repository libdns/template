package muumuu

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/libdns/libdns"
)

// normalizeZone normalizes a zone name to a lowercase absolute name with a trailing dot.
func normalizeZone(zone string) (string, error) {
	z := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(zone)), ".")
	if z == "" {
		return "", fmt.Errorf("muumuu: zone name is empty")
	}
	return z + ".", nil
}

// absoluteKey returns the key used to compare record names: a lowercase absolute name with a trailing dot.
func absoluteKey(fqdn string) string {
	return strings.TrimSuffix(strings.ToLower(fqdn), ".") + "."
}

// relativeName converts an API fqdn to a name relative to the zone. zone is a
// value normalized by normalizeZone. A name outside the zone is returned
// as-is. The original letter case is preserved.
func relativeName(fqdn, zone string) string {
	trimmed := strings.TrimSuffix(fqdn, ".")
	lower := strings.ToLower(trimmed)
	zoneName := strings.TrimSuffix(zone, ".")
	if lower != zoneName && !strings.HasSuffix(lower, "."+zoneName) {
		return fqdn
	}
	rel := libdns.RelativeName(lower, zone)
	if rel == "@" || len(rel) > len(trimmed) {
		return rel
	}
	return trimmed[:len(rel)]
}

// isHostnameType reports whether the value of the record type is a hostname.
func isHostnameType(typ string) bool {
	switch typ {
	case "CNAME", "NS", "ALIAS":
		return true
	}
	return false
}

// isWritableType reports whether AppendRecords and SetRecords accept the record type.
func isWritableType(typ string) bool {
	switch typ {
	case "A", "AAAA", "CNAME", "MX", "TXT", "NS", "ALIAS":
		return true
	}
	return false
}

// libdnsData converts an API record to the libdns Data representation.
// Hostnames become absolute names with a trailing dot, and MX becomes
// "<priority> <target>".
func libdnsData(r dnsRecord) string {
	typ := strings.ToUpper(r.Type)
	switch {
	case typ == "MX":
		pri := 0
		if r.Priority != nil {
			pri = *r.Priority
		}
		return fmt.Sprintf("%d %s.", pri, strings.TrimSuffix(r.Value, "."))
	case isHostnameType(typ):
		return strings.TrimSuffix(r.Value, ".") + "."
	}
	return r.Value
}

// toRecord converts an API record to a libdns record. A, AAAA, CNAME, MX, TXT
// and NS are returned as typed structs. Types libdns does not handle (ALIAS,
// SRV, CAA and so on) and values that fail to parse are returned as libdns.RR.
func toRecord(zone string, r dnsRecord) libdns.Record {
	typ := strings.ToUpper(r.Type)
	rr := libdns.RR{
		Name: relativeName(r.FQDN, zone),
		TTL:  time.Duration(r.TTL) * time.Second,
		Type: typ,
		Data: libdnsData(r),
	}
	switch typ {
	case "A", "AAAA", "CNAME", "MX", "TXT", "NS":
		if rec, err := rr.Parse(); err == nil {
			return rec
		}
	}
	return rr
}

// canonData returns the canonical form used for comparison, per record type.
// data is the libdns Data representation.
//   - A, AAAA: the canonical form of the IP address
//   - CNAME, NS, ALIAS: the lowercase hostname without a trailing dot
//   - MX: "<priority> <lowercase target without a trailing dot>"
//   - others: unchanged
func canonData(typ, data string) (string, error) {
	switch typ {
	case "A", "AAAA":
		ip, err := netip.ParseAddr(strings.TrimSpace(data))
		if err != nil {
			return "", fmt.Errorf("invalid IP address %q", data)
		}
		return ip.String(), nil
	case "CNAME", "NS", "ALIAS":
		return strings.ToLower(strings.TrimSuffix(data, ".")), nil
	case "MX":
		pri, target, err := parseMX(data)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("%d %s", pri, strings.ToLower(target)), nil
	}
	return data, nil
}

// parseMX splits "<priority> <target>" and strips the trailing dot of the target.
func parseMX(data string) (uint16, string, error) {
	fields := strings.Fields(data)
	if len(fields) != 2 {
		return 0, "", fmt.Errorf("malformed MX data %q; expected 'preference target'", data)
	}
	pri, err := strconv.ParseUint(fields[0], 10, 16)
	if err != nil {
		return 0, "", fmt.Errorf("invalid MX preference %q", fields[0])
	}
	return uint16(pri), strings.TrimSuffix(fields[1], "."), nil
}

// recordCanon returns the canonical form of an API record for comparison.
// A value without a canonical form is returned unchanged.
func recordCanon(r dnsRecord) string {
	data := libdnsData(r)
	c, err := canonData(strings.ToUpper(r.Type), data)
	if err != nil {
		return data
	}
	return c
}

// writeSpec is the normalized form of an input record used for writing (POST).
type writeSpec struct {
	nameKey  string // Name for comparison (lowercase, trailing dot).
	fqdn     string // Name sent to the API (absolute, trailing dot).
	typ      string
	value    string // Value sent to the API.
	priority *int   // MX priority.
	canon    string // Canonical form of the value, for comparison.
}

// newWriteSpec converts a libdns record for writing. The accepted types are A,
// AAAA, CNAME, MX, TXT, NS and ALIAS. The TTL is fixed, so the input TTL is
// ignored.
func newWriteSpec(zone string, rec libdns.Record) (writeSpec, error) {
	rr := rec.RR()
	typ := strings.ToUpper(rr.Type)
	if !isWritableType(typ) {
		return writeSpec{}, fmt.Errorf("muumuu: unsupported record type %q for writing (supported: A, AAAA, CNAME, MX, TXT, NS, ALIAS)", rr.Type)
	}
	fqdn := libdns.AbsoluteName(rr.Name, zone)
	if !strings.HasSuffix(fqdn, ".") {
		fqdn += "."
	}
	s := writeSpec{nameKey: absoluteKey(fqdn), fqdn: fqdn, typ: typ}

	switch typ {
	case "A", "AAAA":
		ip, err := netip.ParseAddr(strings.TrimSpace(rr.Data))
		if err != nil {
			return writeSpec{}, fmt.Errorf("muumuu: invalid IP address %q for %s record %q", rr.Data, typ, rr.Name)
		}
		if (typ == "A") != ip.Is4() {
			return writeSpec{}, fmt.Errorf("muumuu: IP address %q does not match record type %s", rr.Data, typ)
		}
		s.value = ip.String()
	case "CNAME", "NS", "ALIAS":
		// The API returns hostnames without a trailing dot (observed), so strip the dot when writing too.
		s.value = strings.TrimSuffix(strings.TrimSpace(rr.Data), ".")
		if s.value == "" {
			return writeSpec{}, fmt.Errorf("muumuu: %s record %q has an empty target", typ, rr.Name)
		}
	case "MX":
		pri, target, err := parseMX(rr.Data)
		if err != nil {
			return writeSpec{}, fmt.Errorf("muumuu: %w", err)
		}
		if target == "" {
			return writeSpec{}, fmt.Errorf("muumuu: MX record %q has an empty target", rr.Name)
		}
		p := int(pri)
		s.value, s.priority = target, &p
	case "TXT":
		if rr.Data == "" {
			return writeSpec{}, fmt.Errorf("muumuu: TXT record %q has empty text", rr.Name)
		}
		s.value = rr.Data
	}

	canon, err := canonData(typ, libdnsDataOf(typ, s))
	if err != nil {
		return writeSpec{}, fmt.Errorf("muumuu: %w", err)
	}
	s.canon = canon
	return s, nil
}

// libdnsDataOf builds the libdns Data representation from a normalized write value.
func libdnsDataOf(typ string, s writeSpec) string {
	if typ == "MX" && s.priority != nil {
		return fmt.Sprintf("%d %s", *s.priority, s.value)
	}
	return s.value
}

// sameMXTarget reports whether the API record is an MX with the same name and
// target as this input, regardless of priority. The API cannot hold two MX
// records with the same name and target and different priorities.
func (s writeSpec) sameMXTarget(r dnsRecord) bool {
	return s.typ == "MX" && absoluteKey(r.FQDN) == s.nameKey && strings.EqualFold(r.Type, "MX") &&
		strings.EqualFold(strings.TrimSuffix(r.Value, "."), s.value)
}

// matches reports whether the API record has the same (name, type, value) as this input.
func (s writeSpec) matches(r dnsRecord) bool {
	return absoluteKey(r.FQDN) == s.nameKey && strings.EqualFold(r.Type, s.typ) && recordCanon(r) == s.canon
}

// deleteSpec is the condition an input record imposes for deletion. An empty
// type or value is not part of the condition.
type deleteSpec struct {
	nameKey string
	typ     string // Empty matches any type.
	data    string // Empty matches any value. libdns Data representation.
}

// newDeleteSpec converts a libdns record to a deletion condition. An input
// with an empty type and value targets every record of that name (the libdns
// contract). The name is required, and an empty name is an error. The value is
// not altered (leading and trailing spaces of a TXT value are part of it).
func newDeleteSpec(zone string, rec libdns.Record) (deleteSpec, error) {
	rr := rec.RR()
	if rr.Name == "" {
		return deleteSpec{}, fmt.Errorf("muumuu: record name is required for deletion")
	}
	typ := strings.ToUpper(rr.Type)
	data := rr.Data
	if typ != "" && data != "" {
		if _, err := canonData(typ, data); err != nil {
			return deleteSpec{}, fmt.Errorf("muumuu: %w", err)
		}
	}
	return deleteSpec{
		nameKey: absoluteKey(libdns.AbsoluteName(rr.Name, zone)),
		typ:     typ,
		data:    data,
	}, nil
}

// matches reports whether the API record satisfies this condition.
func (d deleteSpec) matches(r dnsRecord) bool {
	if absoluteKey(r.FQDN) != d.nameKey {
		return false
	}
	typ := strings.ToUpper(r.Type)
	if d.typ != "" && d.typ != typ {
		return false
	}
	if d.data == "" {
		return true
	}
	want, err := canonData(typ, d.data)
	if err != nil {
		return false
	}
	return want == recordCanon(r)
}
