package client

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/libdns/libdns"
	"github.com/pbergman/provider"
)

func (c *client) getZoneGroup(rr *libdns.RR, records []*DNSRecord) *DNSRecord {

	for _, record := range records {
		if strings.EqualFold(record.Type, rr.Type) && strings.EqualFold(record.Name, rr.Name) {
			return record
		}
	}

	return nil
}

func (c *client) SetDNSList(ctx context.Context, domain string, change provider.ChangeList) ([]libdns.Record, error) {

	if false == change.Has(provider.Delete|provider.Create) {
		return nil, nil
	}

	updates, deletes := c.getChangeAction(ctx, change)

	var buf = c.buf.Get().(*buf)

	defer buf.Close()

	if nil != updates {
		if err := json.NewEncoder(buf).Encode(updates); err != nil {
			return nil, err
		}

		if err := c.send(ctx, c.toZonesPath(domain), http.MethodPut, buf, nil); err != nil {
			return nil, err
		}

		buf.Reset()
	}

	if nil != deletes {

		if err := json.NewEncoder(buf).Encode(deletes); err != nil {
			return nil, err
		}

		if err := c.send(ctx, c.toZonesPath(domain), http.MethodDelete, buf, nil); err != nil {
			return nil, err
		}
	}

	return nil, nil
}

func (c *client) GetDNSList(ctx context.Context, domain string) ([]libdns.Record, error) {

	var data []*DNSRecord

	if err := c.send(ctx, c.toZonesPath(domain), http.MethodGet, nil, &data); err != nil {
		return nil, err
	}
	//
	var records = make([]libdns.Record, 0)

	for i, c := 0, len(data); i < c; i++ {

		for _, record := range data[i].Records {

			if record.Content[0] == '\'' || record.Content[0] == '"' {
				record.Content, _ = strconv.Unquote(record.Content)
			}

			records = append(records, &libdns.RR{
				Name: libdns.RelativeName(data[i].Name, domain),
				Type: data[i].Type,
				Data: record.Content,
				TTL:  time.Duration(data[i].Expire) * time.Second,
			})
		}
	}

	return records, nil
}

func (a *client) toZonesPath(domain string) string {
	return fmt.Sprintf("dns/v1/zones/%s", url.PathEscape(strings.TrimSuffix(domain, ".")))
}
