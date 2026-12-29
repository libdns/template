package openprovider

import (
	"testing"
	"time"

	"github.com/libdns/libdns"
	"github.com/libdns/openprovider/client"
)

func TestRecordPriorityConversion(t *testing.T) {
	input := libdns.MX{Name: "mail", Preference: 10, Target: "mx.example.com.", TTL: time.Minute}
	records, err := toAPIRecords("example.com.", []libdns.Record{input})
	if err != nil {
		t.Fatal(err)
	}

	if len(records) != 1 || records[0].Prio != 10 || records[0].Value != "mx.example.com." {
		t.Fatalf("unexpected API record: %#v", records)
	}

	converted, err := fromAPIRecords("example.com.", records)
	if err != nil {
		t.Fatal(err)
	}

	got, ok := converted[0].(libdns.MX)
	if !ok || got.Preference != 10 || got.Target != "mx.example.com." {
		t.Fatalf("unexpected libdns record: %#v", converted[0])
	}
}

func TestDeleteFilters(t *testing.T) {
	txt := client.APIRecord{Name: "www.example.com", Type: "TXT", TTL: 600, Value: "\"token\""}
	for _, rec := range []libdns.Record{
		libdns.TXT{Name: "www"}, libdns.RR{Name: "www", Type: "TXT"}, libdns.RR{Name: "www", Data: "token"},
	} {
		filters, err := deleteFilters("example.com.", []libdns.Record{rec})
		if err != nil || !matchesDelete(txt, filters[0]) {
			t.Fatalf("%+v did not match: %v", rec, err)
		}
	}
	if matchesDelete(txt, libdns.RR{Name: txt.Name, Data: "other"}) {
		t.Fatal("matched unrelated value")
	}
	mx := client.APIRecord{Name: txt.Name, Type: "MX", Prio: 10, Value: "mail.example.com."}
	if !matchesDelete(mx, libdns.RR{Name: txt.Name, Data: "10 mail.example.com."}) {
		t.Fatal("missing MX priority")
	}
}

func TestRelativeNames(t *testing.T) {
	for _, zone := range []string{"example.com", "EXAMPLE.com."} {
		for name, want := range map[string]string{"WWW.Example.COM": "WWW", "Example.COM.": "@", "example.com": "@", "xexample.com": "xexample.com"} {
			if got := relativeName(name, zone); got != want {
				t.Errorf("relativeName(%q,%q)=%q, want %q", name, zone, got, want)
			}
		}
	}
}

func TestEmptyTXT(t *testing.T) {
	records, err := toAPIRecords("example.com", []libdns.Record{libdns.TXT{Name: "test"}, libdns.RR{Name: "test", Type: "TXT"}})
	if err != nil {
		t.Fatal(err)
	}
	if records[0] != records[1] || records[0].Value != "\"\"" {
		t.Fatalf("unexpected TXT values %+v", records)
	}
}

func TestMXComparison(t *testing.T) {
	original := client.APIRecord{Name: "example.com", Type: "MX", TTL: 600, Prio: 10, Value: "Mail.Example.com"}
	requested := original
	requested.Value = "mail.example.com."
	if !equalRecord(original, requested) || !equalRecord(requested, original) {
		t.Fatal("equivalent MX targets triggered replacement")
	}
	filter := libdns.RR{Name: original.Name, Type: "MX", Data: "10 mail.example.com."}
	if !matchesDelete(original, filter) {
		t.Fatal("equivalent MX deletion missed")
	}
	for _, value := range []string{"20 mail.example.com.", "10 other.example.com."} {
		filter.Data = value
		if matchesDelete(original, filter) {
			t.Errorf("matched %q", value)
		}
	}
	requested.Prio = 20
	changes := reconcile([]client.APIRecord{original}, []client.APIRecord{requested})
	if len(changes.Update) != 1 || changes.Update[0].OriginalRecord != original {
		t.Fatalf("priority update: %+v", changes)
	}
	if equalTarget("MX", ".", "") {
		t.Fatal("null MX matched missing target")
	}
}
