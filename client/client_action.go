package client

import (
	"context"
	"iter"
	"time"

	"github.com/libdns/libdns"
	"github.com/pbergman/provider"
)

type SetAction uint8

const (
	SetActionAppend SetAction = 1 << iota
	SetActionGet
	SetActionSet
	SetActionDelete
	SetActionList
	SetActionCtxKey string = "mode"
)

func (c *client) getContextAction(ctx context.Context) SetAction {

	if v, o := ctx.Value(SetActionCtxKey).(SetAction); o {
		return v
	}

	return SetAction(0)
}

func (c *client) records(change provider.ChangeList, state provider.ChangeState) iter.Seq[*libdns.RR] {
	return func(yield func(*libdns.RR) bool) {
		for record := range change.Iterate(state) {
			if record.Name == "" {
				record.Name = "@"
			}
			if record.TTL == 0 {
				record.TTL = 60 * time.Second
			}
			if false == yield(record) {
				return
			}
		}
	}
}

func (c *client) getChangeAction(ctx context.Context, change provider.ChangeList) (*UpdatePayload, *DeletePayload) {

	var (
		update  *UpdatePayload
		deletes *DeletePayload
		action  = c.getContextAction(ctx)
	)

	if change.Has(provider.Create) {

		update = &UpdatePayload{
			Overwrite: true,
			Zone:      make([]*DNSRecord, 0),
		}

		var handled = make(map[string]map[string]bool)

		for create := range c.records(change, provider.Create) {

			if _, ok := handled[create.Type]; !ok {
				handled[create.Type] = make(map[string]bool)
			}

			if _, ok := handled[create.Type][create.Name]; ok {
				continue
			}

			handled[create.Type][create.Name] = true

			if x := c.getZoneGroup(create, update.Zone); x != nil {
				if SetActionAppend == action || false == x.has(create.Data) {
					x.Records = append(x.Records, &DNSRecordResource{
						Content: create.Data,
					})
					if int(create.TTL.Seconds()) < x.Expire {
						x.Expire = int(create.TTL.Seconds())
					}
				}
				continue
			}
			update.Zone = append(update.Zone, NewDNSRecord(create, false, SetActionAppend == action, change))
		}
	}

	if change.Has(provider.Delete) {
		for remove := range c.records(change, provider.Delete) {

			// if in group we should have already a completed list as
			// newDNSRecord will append all record not marked for deletion
			if nil == update || nil == c.getZoneGroup(remove, update.Zone) {
				// should have no deletes in append
				var zone = NewDNSRecord(remove, true, false, change)
				if len(zone.Records) == 0 {
					if deletes == nil {
						deletes = &DeletePayload{
							Filters: []*DeletePayloadFilter{
								{
									Name: remove.Name,
									Type: remove.Type,
								},
							},
						}
					} else if false == deletes.has(remove.Type, remove.Name) {
						deletes.Filters = append(deletes.Filters, &DeletePayloadFilter{
							Name: remove.Name,
							Type: remove.Type,
						})
					}
				} else {

					if nil == update {
						update = &UpdatePayload{
							Overwrite: true,
							Zone: []*DNSRecord{
								zone,
							},
						}
					} else {
						update.Zone = append(update.Zone, zone)
					}
				}
			}
		}
	}

	return update, deletes
}
