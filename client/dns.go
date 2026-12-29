package client

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/libdns/libdns"
)

// GetZone retrieves one zone and its records.
func (c *Client) GetZone(ctx context.Context, zone string) (Zone, error) {
	if err := c.gate.Acquire(ctx); err != nil {
		return Zone{}, err
	}

	defer c.gate.Release()

	var response apiResponse[Zone]
	path := "/dns/zones/" + url.PathEscape(strings.TrimSuffix(zone, ".")) + "?with_records=true"
	if err := c.do(ctx, http.MethodGet, path, nil, &response); err != nil {
		return Zone{}, fmt.Errorf("get zone %q: %w", zone, err)
	}

	if response.Code != 0 {
		return Zone{}, fmt.Errorf("openprovider API: %s (code %d)", response.Desc, response.Code)
	}

	if response.Data.Name == "" {
		response.Data.Name = strings.TrimSuffix(zone, ".")
	}

	for i := range response.Data.Records {
		normalizeAPIRecord(&response.Data.Records[i], response.Data.Name)
	}

	return response.Data, nil
}

// ListZones retrieves all zones visible to the account, following API pages.
func (c *Client) ListZones(ctx context.Context) ([]Zone, error) {
	if err := c.gate.Acquire(ctx); err != nil {
		return nil, err
	}

	defer c.gate.Release()

	const limit = 500
	var zones []Zone
	for {
		var response apiResponse[zoneListData]
		query := url.Values{"limit": {strconv.Itoa(limit)}, "offset": {strconv.Itoa(len(zones))}}
		path := "/dns/zones?" + query.Encode()
		if err := c.do(ctx, http.MethodGet, path, nil, &response); err != nil {
			return nil, fmt.Errorf("list zones at offset %d: %w", len(zones), err)
		}

		if response.Code != 0 {
			return nil, fmt.Errorf("openprovider API: %s (code %d)", response.Desc, response.Code)
		}

		zones = append(zones, response.Data.Results...)

		if len(response.Data.Results) == 0 || (response.Data.Total > 0 && len(zones) >= response.Data.Total) || (response.Data.Total == 0 && len(response.Data.Results) < limit) {
			return zones, nil
		}
	}
}

// UpdateRecords applies record changes to a zone.
func (c *Client) UpdateRecords(ctx context.Context, zone string, updates RecordUpdates) error {
	if len(updates.Add)+len(updates.Remove)+len(updates.Update)+len(updates.Replace) == 0 {
		return ctx.Err()
	}
	updates = relativeRecordNames(zone, updates)

	if err := validateRecordTTLs(updates); err != nil {
		return err
	}

	if err := c.gate.Acquire(ctx); err != nil {
		return err
	}

	defer c.gate.Release()

	body := struct {
		Name    string        `json:"name"`
		Records RecordUpdates `json:"records"`
	}{Name: strings.TrimSuffix(zone, "."), Records: updates}

	var response apiResponse[struct{}]
	path := "/dns/zones/" + url.PathEscape(strings.TrimSuffix(zone, "."))
	if err := c.do(ctx, http.MethodPut, path, body, &response); err != nil {
		return fmt.Errorf("update records in zone %q: %w", zone, err)
	}

	if response.Code != 0 {
		return fmt.Errorf("openprovider API: %s (code %d)", response.Desc, response.Code)
	}

	return nil
}

func relativeRecordNames(zone string, updates RecordUpdates) RecordUpdates {
	updates.Add = relativeRecords(zone, updates.Add)
	updates.Remove = relativeRecords(zone, updates.Remove)
	updates.Replace = relativeRecords(zone, updates.Replace)
	updates.Update = append([]RecordUpdate(nil), updates.Update...)
	for i := range updates.Update {
		updates.Update[i].OriginalRecord = relativeRecordName(zone, updates.Update[i].OriginalRecord)
		updates.Update[i].Record = relativeRecordName(zone, updates.Update[i].Record)
	}

	return updates
}

func relativeRecords(zone string, records []APIRecord) []APIRecord {
	if records == nil {
		return nil
	}

	relative := append([]APIRecord(nil), records...)
	for i := range relative {
		relative[i] = relativeRecordName(zone, relative[i])
	}

	return relative
}

func relativeRecordName(zone string, record APIRecord) APIRecord {
	zone = strings.TrimSuffix(zone, ".")
	if strings.EqualFold(record.Name, zone) {
		record.Name = ""
	} else if strings.HasSuffix(strings.ToLower(record.Name), "."+strings.ToLower(zone)) {
		record.Name = record.Name[:len(record.Name)-len(zone)-1]
	}

	return record
}

func validateRecordTTLs(updates RecordUpdates) error {
	for _, record := range updates.Add {
		if err := validateRecordTTL(record); err != nil {
			return fmt.Errorf("validate added record: %w", err)
		}
	}

	for _, record := range updates.Replace {
		if err := validateRecordTTL(record); err != nil {
			return fmt.Errorf("validate replaced record: %w", err)
		}
	}

	for _, update := range updates.Update {
		if err := validateRecordTTL(update.Record); err != nil {
			return fmt.Errorf("validate updated record: %w", err)
		}
	}

	return nil
}

func validateRecordTTL(record APIRecord) error {
	if record.TTL < minimumRecordTTL {
		return fmt.Errorf("record %q has TTL %d; Openprovider requires a minimum TTL of %d seconds", record.Name, record.TTL, minimumRecordTTL)
	}

	return nil
}

func normalizeAPIRecord(record *APIRecord, zone string) {
	zone = strings.TrimSuffix(zone, ".")
	record.Name = strings.TrimSuffix(record.Name, ".")
	if !strings.EqualFold(record.Name, zone) && !strings.HasSuffix(strings.ToLower(record.Name), "."+strings.ToLower(zone)) {
		record.Name = strings.TrimSuffix(libdns.AbsoluteName(record.Name, zone), ".")
	}

	if strings.EqualFold(record.Type, "TXT") {
		if value, err := strconv.Unquote(record.Value); err == nil {
			record.Value = value
		}
		record.Value = strconv.Quote(record.Value)
	}
}
