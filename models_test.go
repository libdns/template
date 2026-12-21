package netsite

import (
	"strings"
	"testing"
	"time"

	"github.com/libdns/libdns"
)

func intPtr(i int) *int { return &i }

// TestRoundTrip checks that converting a libdns record to the API form and
// back gives the same record, and that the API form is what Netsite expects.
func TestRoundTrip(t *testing.T) {
	tests := []struct {
		name   string
		in     libdns.Record
		wantOp apiBatchOp
	}{
		{
			name:   "TXT plain",
			in:     libdns.TXT{Name: "_acme-challenge", Text: "abc-123", TTL: time.Minute},
			wantOp: apiBatchOp{Action: "create", Host: "_acme-challenge", Type: "TXT", Value: "abc-123", TTLSeconds: 60},
		},
		{
			name:   "TXT with quotes and spaces is sent quoted",
			in:     libdns.TXT{Name: "q", Text: ` say "hi" `},
			wantOp: apiBatchOp{Action: "create", Host: "q", Type: "TXT", Value: `" say \"hi\" "`},
		},
		{
			name:   "MX priority is split out, trailing dot removed",
			in:     libdns.MX{Name: "@", Preference: 10, Target: "mail.example.dk.", TTL: time.Hour},
			wantOp: apiBatchOp{Action: "create", Host: "@", Type: "MX", Value: "mail.example.dk", Priority: intPtr(10), TTLSeconds: 3600},
		},
		{
			name:   "SRV",
			in:     libdns.SRV{Service: "sip", Transport: "tcp", Name: "@", Priority: 10, Weight: 20, Port: 5060, Target: "sip.example.dk.", TTL: time.Hour},
			wantOp: apiBatchOp{Action: "create", Host: "_sip._tcp", Type: "SRV", Value: "20 5060 sip.example.dk", Priority: intPtr(10), TTLSeconds: 3600},
		},
		{
			name:   "CNAME",
			in:     libdns.CNAME{Name: "www", Target: "example.dk.", TTL: time.Hour},
			wantOp: apiBatchOp{Action: "create", Host: "www", Type: "CNAME", Value: "example.dk", TTLSeconds: 3600},
		},
		{
			name:   "CAA",
			in:     libdns.CAA{Name: "@", Tag: "issue", Value: "letsencrypt.org", TTL: time.Hour},
			wantOp: apiBatchOp{Action: "create", Host: "@", Type: "CAA", Value: `0 issue "letsencrypt.org"`, TTLSeconds: 3600},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			op, err := fromLibdns(tt.in)
			if err != nil {
				t.Fatalf("fromLibdns: %v", err)
			}
			if op.Host != tt.wantOp.Host || op.Type != tt.wantOp.Type || op.Value != tt.wantOp.Value ||
				op.TTLSeconds != tt.wantOp.TTLSeconds || deref(op.Priority) != deref(tt.wantOp.Priority) {
				t.Fatalf("fromLibdns:\n got  %+v\n want %+v", op, tt.wantOp)
			}

			// The API returns TXT decoded, unless it needs the quoted form;
			// either way toLibdns must give the original record back.
			back := toLibdns(apiRecord{Host: op.Host, Type: op.Type, Value: op.Value, TTLSeconds: op.TTLSeconds, Priority: op.Priority})
			if back.RR() != tt.in.RR() {
				t.Fatalf("round trip:\n got  %+v\n want %+v", back.RR(), tt.in.RR())
			}
		})
	}
}

func TestDecodeTXT(t *testing.T) {
	tests := []struct {
		name    string
		value   string
		want    string
		wantErr bool
	}{
		{name: "plain", value: `plain text`, want: `plain text`},
		{name: "two strings are joined", value: `"v=DKIM1; p=AB" "CD"`, want: `v=DKIM1; p=ABCD`},
		{name: "escaped quotes", value: `"a \"quoted\" word"`, want: `a "quoted" word`},
		{name: "escaped backslash and byte value", value: `"back\\slash \065"`, want: `back\slash A`},

		{name: "unterminated", value: `"unterminated`, wantErr: true},
		{name: "text after the quoted string", value: `"a" b`, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := decodeTXT(tt.value)
			if (err != nil) != tt.wantErr {
				t.Fatalf("decodeTXT(%q) error = %v, wantErr %v", tt.value, err, tt.wantErr)
			}
			if got != tt.want {
				t.Errorf("decodeTXT(%q) = %q, want %q", tt.value, got, tt.want)
			}
		})
	}
}

func TestAPITTL(t *testing.T) {
	tests := []struct {
		name string
		ttl  time.Duration
		want int
	}{
		{"zero means unset", 0, 0},
		{"raised to the minimum", time.Second, 60},
		{"within limits", 5 * time.Minute, 300},
		{"lowered to the maximum", 48 * time.Hour, 86400},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := apiTTL(tt.ttl); got != tt.want {
				t.Errorf("apiTTL(%v) = %d, want %d", tt.ttl, got, tt.want)
			}
		})
	}
}

func TestEncodeTXT(t *testing.T) {
	long := strings.Repeat("x", 700)

	tests := []struct {
		name string
		text string
		want string
	}{
		// Sent as is.
		{"plain", `plain`, `plain`},
		{"quotes inside", `say "hi" to me`, `say "hi" to me`},
		{"quote at start only", `"hi" there`, `"hi" there`},
		{"backslash", `back\slash`, `back\slash`},
		{"tab and UTF-8", "tab\tinside æøå", "tab\tinside æøå"},
		{"long text is split by the API", long, long},

		// Quoted, because the API would misread them.
		{"leading space", ` lead`, `" lead"`},
		{"trailing space", `trail `, `"trail "`},
		{"wrapped in quotes", `"hello"`, `"\"hello\""`},
		{"lone double quote", `"`, `"\""`},
		{"looks like a split value", `a" "b`, `"a\" \"b"`},
		{"escapes backslash and quote", ` back\slash "hi"`, `" back\\slash \"hi\""`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := encodeTXT(tt.text); got != tt.want {
				t.Errorf("encodeTXT(%q) = %q, want %q", tt.text, got, tt.want)
			}
		})
	}
}

// TestTXTRoundTrip checks that every text we send is the text the consumer
// gets back, also when it looks like quoted form but isn't.
func TestTXTRoundTrip(t *testing.T) {
	tests := []struct {
		name string
		text string
	}{
		{"plain", `plain`},
		{"leading space", ` leading space`},
		{"trailing space", `trailing space `},
		{"quote at end only", `say "hi"`},
		{"quote at start only", `"hi" there`},
		{"wrapped in quotes", `"hello"`},
		{"lone double quote", `"`},
		{"looks like a split value", `a" "b`},
		{"tab and quote", "a\t\"b "},
		{"backslash and quotes", `back\slash "quoted" `},
		{"UTF-8 in quotes", `"æøå"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := libdns.TXT{Name: "x", TTL: time.Minute, Text: tt.text}
			op, err := fromLibdns(in)
			if err != nil {
				t.Fatalf("fromLibdns: %v", err)
			}
			got := toLibdns(apiRecord{Host: op.Host, Type: op.Type, Value: op.Value, TTLSeconds: 60})
			if got != in {
				t.Errorf("got %#v, want %#v (sent %q)", got, in, op.Value)
			}
		})
	}
}
