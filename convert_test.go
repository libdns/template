package muumuu

import "testing"

func TestRelativeName(t *testing.T) {
	cases := []struct{ fqdn, want string }{
		{"example.com.", "@"},
		{"EXAMPLE.com.", "@"},
		{"www.example.com.", "www"},
		{"WWW.Example.com.", "WWW"},
		{"a.b.example.com.", "a.b"},
		{"*.example.com.", "*"},
		{"_dmarc.example.com.", "_dmarc"},
		{"xexample.com.", "xexample.com."},
		{"www.example.net.", "www.example.net."},
	}
	for _, c := range cases {
		if got := relativeName(c.fqdn, "example.com."); got != c.want {
			t.Errorf("relativeName(%q) = %q, want %q", c.fqdn, got, c.want)
		}
	}
}

func TestNormalizeZone(t *testing.T) {
	for in, want := range map[string]string{"example.com": "example.com.", "Example.COM.": "example.com.", " example.com ": "example.com."} {
		got, err := normalizeZone(in)
		if err != nil || got != want {
			t.Errorf("normalizeZone(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", ".", "  "} {
		if _, err := normalizeZone(in); err == nil {
			t.Errorf("normalizeZone(%q): expected an error", in)
		}
	}
}

func TestCanonData(t *testing.T) {
	cases := []struct{ typ, a, b string }{
		{"AAAA", "2001:db8::1", "2001:0db8:0:0:0:0:0:1"},
		{"CNAME", "a.example.net.", "a.example.net"},
		{"MX", "10 mail.example.net.", "10  mail.example.net"},
		{"TXT", "x", "x"},
		{"CNAME", "WWW.Example.NET.", "www.example.net"},
		{"NS", "NS1.Example.net", "ns1.example.NET."},
		{"ALIAS", "LB.example.net", "lb.example.net."},
		{"MX", "10 Mail.Example.net.", "10 mail.example.net"},
	}
	for _, c := range cases {
		a, err1 := canonData(c.typ, c.a)
		b, err2 := canonData(c.typ, c.b)
		if err1 != nil || err2 != nil || a != b {
			t.Errorf("%s: %q vs %q -> %q, %q (%v, %v)", c.typ, c.a, c.b, a, b, err1, err2)
		}
	}
	if a, _ := canonData("MX", "10 m."); a == mustCanon("MX", "20 m.") {
		t.Error("MX preference must be significant")
	}
	if a, _ := canonData("TXT", "A"); a == "a" {
		t.Error("TXT must be case-sensitive")
	}
}

func mustCanon(typ, data string) string {
	s, _ := canonData(typ, data)
	return s
}
