package netsite

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/libdns/libdns"
)

// This file holds the JSON types of the netsite API
// (https://api.netsite.app, OpenAPI document at /openapi.json) and the
// conversion between them and libdns records.

// apiResponse is the envelope around every JSON response. The type parameter
// T is the shape of data, which differs per operation.
type apiResponse[T any] struct {
	Success bool      `json:"success"`
	Data    T         `json:"data"`
	Error   *apiError `json:"error"`
	Meta    apiMeta   `json:"meta"`
}

type apiMeta struct {
	RequestID string `json:"request_id"`
}

// apiError is the error object of a failed response.
type apiError struct {
	Code              string            `json:"code"`
	Message           string            `json:"message"`
	Errors            map[string][]any  `json:"errors,omitempty"` // field errors on 422
	RetryAfterSeconds int               `json:"retry_after_seconds,omitempty"`
	Outcomes          []apiBatchOutcome `json:"outcomes,omitempty"` // batch that applied nothing
}

// apiZone is an item of GET /v1/domains/dns/zones.
type apiZone struct {
	Domain string `json:"domain"` // punycode, no trailing dot
}

// apiZoneDetail is the data of GET /v1/domains/{domain}/dns.
type apiZoneDetail struct {
	Domain  string      `json:"domain"`
	Serial  *int64      `json:"serial"` // nil if the zone has no readable SOA
	Records []apiRecord `json:"records"`
}

// apiRecord is a record as GET /v1/domains/{domain}/dns returns it.
//
// The id changes whenever any record with the same host and type is
// written, so ids must always come from a fresh read.
type apiRecord struct {
	ID         string `json:"id"`
	Host       string `json:"host"` // relative, "@" for the apex, no trailing dot
	Type       string `json:"type"`
	Value      string `json:"value"`
	TTLSeconds int    `json:"ttl_seconds"`
	Priority   *int   `json:"priority"` // MX and SRV only
}

// apiBatchRequest is the body of POST /v1/domains/{domain}/dns/records/batch.
type apiBatchRequest struct {
	Operations []apiBatchOp `json:"operations"`
	// ExpectedSerial makes the server refuse the batch with 409
	// DNS_ZONE_CHANGED if the zone changed since we read it.
	ExpectedSerial *int64 `json:"expected_serial,omitempty"`
}

// apiBatchOp is one operation of a batch. The API refuses unknown or
// inapplicable fields, so everything is omitempty.
type apiBatchOp struct {
	Action     string `json:"action"` // create, delete
	ID         string `json:"id,omitempty"`
	Host       string `json:"host,omitempty"`
	Type       string `json:"type,omitempty"`
	Value      string `json:"value,omitempty"`
	TTLSeconds int    `json:"ttl_seconds,omitempty"`
	Priority   *int   `json:"priority,omitempty"`
}

// apiBatchResult is the data of a batch response (HTTP 200 or 207).
type apiBatchResult struct {
	Outcomes []apiBatchOutcome `json:"outcomes"`
}

// apiBatchOutcome is the result of one batch operation.
type apiBatchOutcome struct {
	Action     string    `json:"action"`
	Host       *string   `json:"host"`
	Type       *string   `json:"type"`
	ID         *string   `json:"id"`
	Outcome    string    `json:"outcome"` // applied, failed, skipped, unknown
	SkipReason string    `json:"skip_reason,omitempty"`
	Error      *apiError `json:"error,omitempty"`
}

// TTL limits of the API, in seconds.
const (
	minTTL = 60
	maxTTL = 86400
)

// apiDomain turns a libdns zone ("example.com.") into the form the API
// expects in paths: lowercase, no trailing dot. IDN zones must already be in
// punycode (xn--...); the API does not convert them.
func apiDomain(zone string) string {
	return strings.ToLower(strings.TrimSuffix(zone, "."))
}

// toLibdns converts an API record to the most specific libdns type available
// (libdns.TXT, libdns.MX, ...). Netsite's URL redirect pseudo-type, and any
// value libdns cannot parse, is returned as a generic libdns.RR.
func toLibdns(ar apiRecord) libdns.Record {
	rr := libdns.RR{
		Name: ar.Host,
		Type: ar.Type,
		TTL:  time.Duration(ar.TTLSeconds) * time.Second,
		Data: ar.Value,
	}

	switch ar.Type {
	case "CNAME", "NS":
		rr.Data = fqdn(ar.Value)
	case "MX":
		rr.Data = fmt.Sprintf("%d %s", deref(ar.Priority), fqdn(ar.Value))
	case "SRV":
		// API value is "weight port target"; libdns wants "priority weight port target".
		f := strings.Fields(ar.Value)
		if len(f) == 3 {
			rr.Data = fmt.Sprintf("%d %s %s %s", deref(ar.Priority), f[0], f[1], fqdn(f[2]))
		}
	case "TXT":
		// On error the value isn't in quoted form (e.g. `"hi" there`), so it
		// is already the plain text.
		if text, err := decodeTXT(ar.Value); err == nil {
			rr.Data = text
		}
	}

	if parsed, err := rr.Parse(); err == nil {
		return parsed
	}
	return rr
}

// fromLibdns converts a libdns record to a batch create operation.
func fromLibdns(rec libdns.Record) (apiBatchOp, error) {
	rr := rec.RR()
	if rr.Name == "" {
		return apiBatchOp{}, errEmptyName(rr)
	}
	op := apiBatchOp{
		Action:     "create",
		Host:       apiHost(rr.Name),
		Type:       strings.ToUpper(rr.Type),
		Value:      rr.Data,
		TTLSeconds: apiTTL(rr.TTL),
	}

	// Parse generic libdns.RR values into their typed form so that MX and SRV
	// can be split into value and priority.
	parsed, err := rr.Parse()
	if err != nil {
		return op, fmt.Errorf("netsite: invalid %s record %q: %w", rr.Type, rr.Name, err)
	}

	switch r := parsed.(type) {
	case libdns.CNAME:
		op.Value = trimDot(r.Target)
	case libdns.NS:
		op.Value = trimDot(r.Target)
	case libdns.MX:
		prio := int(r.Preference)
		op.Priority = &prio
		op.Value = trimDot(r.Target)
	case libdns.SRV:
		prio := int(r.Priority)
		op.Priority = &prio
		op.Value = fmt.Sprintf("%d %d %s", r.Weight, r.Port, trimDot(r.Target))
	case libdns.TXT:
		op.Value = encodeTXT(r.Text)
	}
	return op, nil
}

// apiHost converts a libdns relative name to the API's host field. Names
// are case-insensitive; the API stores them in lowercase.
func apiHost(name string) string {
	return strings.ToLower(name)
}

// errEmptyName is returned for a record without a name. libdns requires a
// name; "@" is the zone apex. An empty name is refused rather than taken as
// the apex, so that a zero-valued record cannot delete the apex records.
func errEmptyName(rr libdns.RR) error {
	return fmt.Errorf("netsite: %s record has an empty name; use \"@\" for the zone apex", rr.Type)
}

// apiTTL converts a libdns TTL to seconds within the API's limits. 0 means
// "not set", which the API turns into the record set's TTL (3600 for a new set).
func apiTTL(ttl time.Duration) int {
	if ttl <= 0 {
		return 0
	}
	s := int(ttl / time.Second)
	return min(max(s, minTTL), maxTTL)
}

// fqdn adds the trailing dot libdns expects on hostname targets. "." (the
// null target of MX and SRV) is left alone.
func fqdn(name string) string {
	if strings.HasSuffix(name, ".") {
		return name
	}
	return name + "."
}

// trimDot removes a trailing dot, except from the null target ".".
func trimDot(name string) string {
	if name == "." {
		return name
	}
	return strings.TrimSuffix(name, ".")
}

func deref(p *int) int {
	if p == nil {
		return 0
	}
	return *p
}

// encodeTXT returns the value to send for a TXT record. The API takes plain
// text, so that is what we send, except for the few texts it would misread.
// Those are wrapped in double quotes, with " and \ escaped by a backslash.
//
// This is separate from JSON escaping, which encoding/json does for us.
func encodeTXT(text string) string {
	if !needsQuoting(text) {
		return text
	}
	return `"` + txtEscaper.Replace(text) + `"`
}

// txtEscaper puts a backslash before each backslash and double quote.
var txtEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`)

// splitTXT matches the gap between two quoted strings: "..." "...".
var splitTXT = regexp.MustCompile(`"\s+"`)

// needsQuoting reports whether the API would misread text sent as is:
//   - leading or trailing whitespace is dropped
//   - text that starts and ends with a quote is unquoted
//   - quote, whitespace, quote is refused as a badly split value
func needsQuoting(text string) bool {
	return text != strings.TrimSpace(text) ||
		strings.HasPrefix(text, `"`) && strings.HasSuffix(text, `"`) ||
		splitTXT.MatchString(text)
}

// decodeTXT undoes the API's quoted form: when a TXT value is made entirely
// of double-quoted strings ("..." "..."), they are unquoted and joined.
// Text that doesn't start with a quote is returned unchanged. Text that does,
// but isn't in quoted form, is an error.
func decodeTXT(value string) (string, error) {
	if !strings.HasPrefix(value, `"`) {
		return value, nil
	}
	var sb strings.Builder
	rest := value
	for rest != "" {
		if rest[0] != '"' {
			return "", fmt.Errorf("malformed quoted TXT value: %q", value)
		}
		// Find the closing quote, skipping escaped characters.
		end := 1
		for ; end < len(rest); end++ {
			if rest[end] == '\\' {
				end++
			} else if rest[end] == '"' {
				break
			}
		}
		if end >= len(rest) {
			return "", fmt.Errorf("unterminated quoted TXT value: %q", value)
		}
		part, err := unescapeTXT(rest[1:end])
		if err != nil {
			return "", err
		}
		sb.WriteString(part)
		rest = strings.TrimLeft(rest[end+1:], " ")
	}
	return sb.String(), nil
}

// unescapeTXT decodes \" \\ and \DDD escapes of one character-string.
func unescapeTXT(s string) (string, error) {
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '\\' {
			sb.WriteByte(c)
			continue
		}
		i++
		if i >= len(s) {
			return "", fmt.Errorf("trailing backslash in TXT value")
		}
		if i+2 < len(s) && isDigit(s[i]) && isDigit(s[i+1]) && isDigit(s[i+2]) {
			n, _ := strconv.Atoi(s[i : i+3])
			if n > 255 {
				return "", fmt.Errorf("invalid escape \\%s in TXT value", s[i:i+3])
			}
			sb.WriteByte(byte(n))
			i += 2
			continue
		}
		sb.WriteByte(s[i])
	}
	return sb.String(), nil
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
