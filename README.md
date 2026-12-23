ArabyHost for [`libdns`](https://github.com/libdns/libdns)
=======================

[![Go Reference](https://pkg.go.dev/badge/test.svg)](https://pkg.go.dev/github.com/libdns/arabyhost)

This package implements the [libdns interfaces](https://github.com/libdns/libdns) for [ArabyHost](https://arabyhost.com/en/domain-reseller/), allowing you to manage the DNS records of domains registered there.

## Configuration

`APIKey` is a key of ArabyHost's [domain API](https://arabyhost.com/en/domain-reseller/docs/). Create one on the **Domain API** page of your ArabyHost panel. It starts with `ahdp_`, and you can limit it to the addresses of your servers.

```go
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/libdns/arabyhost"
	"github.com/libdns/libdns"
)

func main() {
	provider := &arabyhost.Provider{APIKey: os.Getenv("ARABYHOST_DOMAIN_KEY")}

	records, err := provider.AppendRecords(context.Background(), "example.com.", []libdns.Record{
		libdns.TXT{Name: "_acme-challenge", Text: "value"},
	})
	fmt.Println(records, err)
}
```

## Caveats

- ArabyHost serves `A`, `AAAA`, `CNAME`, `MX` and `TXT` records. Another type returns an error before anything is changed.
- Every record is served with a TTL of 5 minutes. The TTL you send is ignored, and it is not compared when records are deleted.
- The domain has to use ArabyHost's DNS records. When it points to other nameservers, writing returns an error and changes nothing.
- The last record of a domain cannot be deleted.
- `SetRecords` is atomic: the zone is written once. `AppendRecords` and `DeleteRecords` change one record at a time, and return what was done along with the error when one fails.
- The API allows 120 calls a minute for each account.

## Testing

`go test` runs against a stand-in for the API. To also run against a domain of yours:

```bash
ARABYHOST_DOMAIN_KEY=ahdp_... ARABYHOST_ZONE=example.com. go test -run TestLive -v
```

It adds, replaces and deletes `TXT` records at `libdns-test` and leaves the other records as they are.
