package noderings

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/libdns/libdns"
)

// maxTXTString is the longest character-string a TXT record can hold (RFC 1035).
const maxTXTString = 255

// recordGroup is the input records for one (name, type), converted to API rdata.
type recordGroup struct {
	name, typ string
	ttl       int
	mixedTTL  bool
	data      []string
	records   []libdns.Record
}

func groupRecords(records []libdns.Record) ([]*recordGroup, error) {
	var out []*recordGroup
	byKey := map[string]*recordGroup{}
	for _, r := range records {
		rr := r.RR()
		name := normalizeName(rr.Name)
		if name == "" {
			return nil, fmt.Errorf("noderings: record name is empty")
		}
		typ := strings.ToUpper(rr.Type)
		if typ == "" {
			return nil, fmt.Errorf("noderings: record %s has no type", name)
		}
		data, err := toRData(typ, rr.Data)
		if err != nil {
			return nil, err
		}
		ttl := apiTTL(rr.TTL)
		key := name + "\x00" + typ
		g := byKey[key]
		if g == nil {
			g = &recordGroup{name: name, typ: typ, ttl: ttl}
			byKey[key] = g
			out = append(out, g)
		} else if g.ttl != ttl {
			g.mixedTTL = true
		}
		g.data = append(g.data, data)
		g.records = append(g.records, r)
	}
	return out, nil
}

func normalizeName(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}

// NodeRings accepts TTLs from 30 seconds to one day.
const (
	minTTL = 30
	maxTTL = 86400
)

func ttlSeconds(d time.Duration) int {
	return int(d / time.Second)
}

// apiTTL fits a TTL into the range the API accepts. A TTL of 0 means "do not
// cache" in libdns, so it becomes the shortest TTL NodeRings allows.
func apiTTL(d time.Duration) int {
	s := ttlSeconds(d)
	if s < minTTL {
		return minTTL
	}
	if s > maxTTL {
		return maxTTL
	}
	return s
}

// toRData converts libdns record data to the zone file syntax the API stores.
func toRData(typ, data string) (string, error) {
	if typ == "TXT" {
		return quoteTXT(data), nil
	}
	if data == "" {
		return "", fmt.Errorf("noderings: %s record has no data", typ)
	}
	if typ == "HTTPS" || typ == "SVCB" {
		return canonicalSvcb(data)
	}
	return data, nil
}

// svcParamKeys are the SvcParamKey numbers from RFC 9460 §14.3.2.
var svcParamKeys = map[string]int{
	"mandatory": 0, "alpn": 1, "no-default-alpn": 2, "port": 3,
	"ipv4hint": 4, "ech": 5, "ipv6hint": 6, "dohpath": 7, "ohttp": 8,
}

func svcParamKey(name string) int {
	if n, ok := svcParamKeys[name]; ok {
		return n
	}
	if strings.HasPrefix(name, "key") {
		if n, err := strconv.Atoi(name[3:]); err == nil {
			return n
		}
	}
	return 1 << 30
}

// canonicalSvcb writes HTTPS/SVCB data with its SvcParams in key order
// (RFC 9460 §2.2). PowerDNS rejects other orders, and libdns serializes the
// params from a map, so the order would otherwise be random.
func canonicalSvcb(data string) (string, error) {
	fields := strings.Fields(data)
	if len(fields) < 2 {
		return "", fmt.Errorf("noderings: invalid SVCB/HTTPS data %q", data)
	}
	head := fields[0] + " " + fields[1]
	rest := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(data), fields[0])), fields[1]))
	if rest == "" {
		return head, nil
	}
	params, err := libdns.ParseSvcParams(rest)
	if err != nil {
		return "", fmt.Errorf("noderings: invalid SvcParams %q: %w", rest, err)
	}
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return svcParamKey(keys[i]) < svcParamKey(keys[j]) })
	var b strings.Builder
	b.WriteString(head)
	for _, k := range keys {
		b.WriteByte(' ')
		b.WriteString(libdns.SvcParams{k: params[k]}.String())
	}
	return b.String(), nil
}

func sameRData(typ, a, b string) bool {
	if typ == "TXT" {
		return unquoteTXT(a) == unquoteTXT(b)
	}
	return strings.EqualFold(strings.Join(strings.Fields(a), " "), strings.Join(strings.Fields(b), " "))
}

// recordFrom converts one API value to the matching libdns record type.
func recordFrom(name, typ string, ttl int, rdata string) (libdns.Record, error) {
	data := rdata
	if typ == "TXT" {
		data = unquoteTXT(rdata)
	}
	rr := libdns.RR{Name: name, TTL: time.Duration(ttl) * time.Second, Type: typ, Data: data}
	rec, err := rr.Parse()
	if err != nil {
		// A value libdns cannot parse is still returned, as an opaque RR.
		return rr, nil
	}
	return rec, nil
}

func withTTL(r libdns.Record, ttl int) libdns.Record {
	rr := r.RR()
	rr.TTL = time.Duration(ttl) * time.Second
	if rec, err := rr.Parse(); err == nil {
		return rec
	}
	return rr
}

func (s recordSet) records() ([]libdns.Record, error) {
	out := make([]libdns.Record, 0, len(s.RData))
	for _, d := range s.RData {
		rec, err := recordFrom(s.Name, s.Type, s.TTL, d)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, nil
}

// quoteTXT turns raw TXT text into zone file syntax: one or more quoted
// strings of at most 255 bytes, with quotes, backslashes and non-printable
// bytes escaped.
func quoteTXT(text string) string {
	if text == "" {
		return `""`
	}
	var parts []string
	for len(text) > 0 {
		n := len(text)
		if n > maxTXTString {
			n = maxTXTString
		}
		parts = append(parts, escapeTXT(text[:n]))
		text = text[n:]
	}
	return strings.Join(parts, " ")
}

func escapeTXT(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '"' || c == '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		case c < 0x20 || c >= 0x7f:
			fmt.Fprintf(&b, "\\%03d", c)
		default:
			b.WriteByte(c)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// unquoteTXT turns zone file TXT syntax back into raw text, joining the
// character-strings. Unquoted words are taken as they are.
func unquoteTXT(s string) string {
	var b strings.Builder
	i := 0
	for i < len(s) {
		switch c := s[i]; {
		case c == ' ' || c == '\t':
			i++
		case c == '"':
			i++
			for i < len(s) && s[i] != '"' {
				i = unescapeByte(s, i, &b)
			}
			i++ // closing quote
		default:
			for i < len(s) && s[i] != ' ' && s[i] != '\t' {
				i = unescapeByte(s, i, &b)
			}
		}
	}
	return b.String()
}

// unescapeByte writes the character at s[i] (handling \X and \DDD) and returns
// the index after it.
func unescapeByte(s string, i int, b *strings.Builder) int {
	if s[i] != '\\' || i+1 >= len(s) {
		b.WriteByte(s[i])
		return i + 1
	}
	if i+3 < len(s) && isDigit(s[i+1]) && isDigit(s[i+2]) && isDigit(s[i+3]) {
		if n, err := strconv.Atoi(s[i+1 : i+4]); err == nil && n <= 255 {
			b.WriteByte(byte(n))
			return i + 4
		}
	}
	b.WriteByte(s[i+1])
	return i + 2
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
