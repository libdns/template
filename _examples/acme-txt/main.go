// acme-txt demonstrates all operations implemented by the Openprovider
// provider against the example zone.
//
// Pass your application's credentials to run. Leave either argument empty
// to use OPENPROVIDER_USERNAME or OPENPROVIDER_PASSWORD for that field.
// If using a .env file, load it into the environment before starting.
// Replace zone with a zone you control that is safe to modify, then run
//
//	go run ./_examples/acme-txt
//
// The example creates a unique TXT record, pauses after each mutation so it
// can be inspected manually, and removes the record before it exits.
package main

import (
	"context"
	"crypto/rand"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/libdns/libdns"
	"github.com/libdns/openprovider"
)

const (
	zone        = "example.com."
	actionPause = 30 * time.Second
)

func main() {
	const username, password = "", "" // Supply credentials here or use the environment fallback.
	if err := run(username, password); err != nil {
		log.Fatal(err)
	}
}

func run(username, password string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	provider := &openprovider.Provider{
		Username: username,
		Password: password,
	}

	// ListZones
	zones, err := provider.ListZones(ctx)
	if err != nil {
		return fmt.Errorf("list zones: %w", err)
	}
	log.Printf("ListZones: found %d zone(s)", len(zones))
	for _, listedZone := range zones {
		log.Printf("  %s", listedZone.Name)
	}

	// GetRecords
	records, err := provider.GetRecords(ctx, zone)
	if err != nil {
		return fmt.Errorf("get records for %s: %w", zone, err)
	}
	log.Printf("GetRecords: %s contains %d record(s)", zone, len(records))

	guid, err := newGUID()
	if err != nil {
		return fmt.Errorf("create GUID: %w", err)
	}

	// Use a unique name so the example does not replace a pre-existing ACME
	// challenge record. The value is a GUID, as a real ACME client might use a
	// challenge token here.
	record := libdns.TXT{
		Name: "_libdns-provider-test-" + strings.ToLower(guid[:8]),
		TTL:  10 * time.Minute,
		Text: guid,
	}

	for _, existing := range records {
		if strings.EqualFold(existing.RR().Name, record.Name) {
			return fmt.Errorf("record name %q already in use", record.Name)
		}
	}
	replacement := record
	replacement.Text = guid + "-modified"
	// An append can succeed even when its response is lost.
	cleanupNeeded := true
	cleanup := []libdns.Record{record, replacement}
	defer func() {
		if !cleanupNeeded {
			return
		}

		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cleanupCancel()
		if _, cleanupErr := provider.DeleteRecords(cleanupCtx, zone, cleanup); cleanupErr != nil {
			log.Printf("cleanup failed for %s: %v", record.Name, cleanupErr)
		} else {
			log.Printf("cleanup completed for %s", record.Name)
		}
	}()

	// AppendRecords
	added, err := provider.AppendRecords(ctx, zone, []libdns.Record{record})
	if err != nil {
		return fmt.Errorf("append record: %w", err)
	}
	log.Printf("AppendRecords: added %s TXT %q", record.Name, added[0].RR().Data)
	pause("after AppendRecords")

	// SetRecords replaces the TXT RRset for this name with the modified value.
	modified, err := provider.SetRecords(ctx, zone, []libdns.Record{replacement})
	if err != nil {
		return fmt.Errorf("set record: %w", err)
	}
	log.Printf("SetRecords: changed %s TXT to %q", record.Name, modified[0].RR().Data)
	pause("after SetRecords")

	// DeleteRecords removes the record created by this example.
	deleted, err := provider.DeleteRecords(ctx, zone, cleanup)
	if err != nil {
		return fmt.Errorf("delete record: %w", err)
	}
	cleanupNeeded = false
	log.Printf("DeleteRecords: deleted %d record(s)", len(deleted))
	pause("after DeleteRecords")

	return nil
}

func pause(after string) {
	log.Printf("pausing %s for %s; inspect the DNS record if desired", after, actionPause)
	time.Sleep(actionPause)
}

// newGUID
func newGUID() (string, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", err
	}

	id[6] = (id[6] & 0x0f) | 0x40
	id[8] = (id[8] & 0x3f) | 0x80

	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", id[0:4], id[4:6], id[6:8], id[8:10], id[10:16]), nil
}
