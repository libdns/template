package openprovider

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/libdns/libdns"
	"github.com/libdns/openprovider/client"
)

func toAPIRecords(zone string, records []libdns.Record) ([]client.APIRecord, error) {
	result := make([]client.APIRecord, 0, len(records))
	for _, record := range records {
		rr := record.RR()
		if rr.Name == "" {
			return nil, fmt.Errorf("record name cannot be empty")
		}

		apiRecord := client.APIRecord{
			Name:  strings.TrimSuffix(libdns.AbsoluteName(rr.Name, zone), "."),
			TTL:   int(rr.TTL / time.Second),
			Type:  strings.ToUpper(rr.Type),
			Value: rr.Data,
		}
		if apiRecord.Type == "TXT" {
			apiRecord.Value = strconv.Quote(rr.Data)
		}

		if err := splitPriority(&apiRecord); err != nil {
			return nil, err
		}

		result = append(result, apiRecord)
	}

	return result, nil
}

func relativeName(name, zone string) string {
	name = strings.TrimSuffix(name, ".")
	zone = strings.TrimSuffix(zone, ".")
	if strings.EqualFold(name, zone) {
		return "@"
	}
	if i := len(name) - len(zone) - 1; i >= 0 && name[i] == '.' && strings.EqualFold(name[i+1:], zone) {
		return name[:i]
	}
	return name
}

func fromAPIRecords(zone string, records []client.APIRecord) ([]libdns.Record, error) {
	result := make([]libdns.Record, 0, len(records))
	for _, record := range records {
		rr := libdns.RR{
			Name: relativeName(record.Name, zone),
			TTL:  time.Duration(record.TTL) * time.Second,
			Type: strings.ToUpper(record.Type),
			Data: recordValue(record),
		}

		parsed, err := rr.Parse()

		if err != nil {
			return nil, fmt.Errorf("parse %s record %q: %w", record.Type, record.Name, err)
		}

		result = append(result, parsed)
	}

	return result, nil
}

func recordValue(record client.APIRecord) string {
	value := joinPriority(record)
	if strings.EqualFold(record.Type, "TXT") {
		if unquoted, err := strconv.Unquote(value); err == nil {
			return unquoted
		}
	}

	return value
}

func splitPriority(record *client.APIRecord) error {
	typeName := strings.ToUpper(record.Type)
	if typeName != "MX" && typeName != "SRV" {
		return nil
	}

	fields := strings.Fields(record.Value)
	if len(fields) == 0 {
		return nil
	}

	priority, err := strconv.Atoi(fields[0])
	if err != nil || priority < 0 {
		return fmt.Errorf("invalid %s priority in record %q", typeName, record.Name)
	}

	record.Prio = priority
	record.Value = strings.Join(fields[1:], " ")

	return nil
}

func joinPriority(record client.APIRecord) string {
	typeName := strings.ToUpper(record.Type)
	if typeName == "MX" || typeName == "SRV" {
		return strconv.Itoa(record.Prio) + " " + record.Value
	}

	return record.Value
}

// Preserve the API's original spelling for updates and removals.
// A single dot represents a null MX and must remain distinct from an empty target.
func equalTarget(kind, a, b string) bool {
	if !strings.EqualFold(kind, "MX") || a == "." || b == "." {
		return a == b
	}
	return strings.EqualFold(strings.TrimSuffix(a, "."), strings.TrimSuffix(b, "."))
}

func matchesData(record client.APIRecord, data string) bool {
	if !strings.EqualFold(record.Type, "MX") {
		return recordValue(record) == data
	}
	preference, target, ok := strings.Cut(data, " ")
	return ok && preference == strconv.Itoa(record.Prio) && equalTarget(record.Type, record.Value, target)
}

func sameSet(a, b client.APIRecord) bool {
	return strings.EqualFold(a.Name, b.Name) && strings.EqualFold(a.Type, b.Type)
}

// Compare deletion filters in libdns form so empty fields stay wildcards.
func deleteFilters(zone string, records []libdns.Record) ([]libdns.RR, error) {
	filters := make([]libdns.RR, 0, len(records))
	for _, rec := range records {
		rr := rec.RR()
		if rr.Name == "" {
			return nil, fmt.Errorf("delete record name cannot be empty")
		}
		rr.Name = strings.TrimSuffix(libdns.AbsoluteName(rr.Name, zone), ".")
		filters = append(filters, rr)
	}
	return filters, nil
}

func matchesDelete(a client.APIRecord, b libdns.RR) bool {
	return strings.EqualFold(a.Name, b.Name) &&
		(b.Type == "" || strings.EqualFold(a.Type, b.Type)) &&
		(b.TTL == 0 || time.Duration(a.TTL)*time.Second == b.TTL) &&
		(b.Data == "" || matchesData(a, b.Data))
}
