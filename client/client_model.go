package client

import (
	"strings"

	"github.com/libdns/libdns"
	"github.com/pbergman/libdns-provider"
)

// https://docs.hostinger.com/api-reference/endpoints/dns/zone/update-dns-records
type UpdatePayload struct {
	Overwrite bool         `json:"overwrite"`
	Zone      []*DNSRecord `json:"zone"`
}

// https://docs.hostinger.com/api-reference/endpoints/dns/zone/delete-dns-records
type DeletePayloadFilter struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

type DeletePayload struct {
	Filters []*DeletePayloadFilter `json:"filters"`
}

func (d *DeletePayload) has(rtype, name string) bool {

	for _, r := range d.Filters {
		if strings.EqualFold(r.Type, rtype) && strings.EqualFold(r.Name, name) {
			return true
		}
	}

	return false
}

// https://docs.hostinger.com/api-reference/endpoints/dns/zone/get-dns-records#model/dnsv1zonerecordresource
type DNSRecord struct {
	Type    string               `json:"type"`
	Name    string               `json:"name"`
	Records []*DNSRecordResource `json:"records"`
	Expire  int                  `json:"ttl"`
}

type DNSRecordResource struct {
	Content    string `json:"content"`
	IsDisabled bool   `json:"is_disabled"`
}

func (d *DNSRecord) has(content string) bool {

	for _, r := range d.Records {
		if r.Content == content {
			return true
		}
	}
	return false
}

func NewDNSRecord(rr *libdns.RR, isDelete bool, change provider.ChangeList) *DNSRecord {

	var record = &DNSRecord{
		Type:    rr.Type,
		Name:    rr.Name,
		Expire:  int(rr.TTL.Seconds()),
		Records: make([]*DNSRecordResource, 0),
	}

	if false == isDelete {
		record.Records = append(record.Records, &DNSRecordResource{
			Content: rr.Data,
		})
	}

	for _, item := range change.GetList() {

		if item == rr {
			continue
		}

		if strings.EqualFold(item.Type, rr.Type) && strings.EqualFold(item.Name, rr.Name) {
			record.Records = append(record.Records, &DNSRecordResource{
				Content: item.Data,
			})
		}
	}

	return record
}
