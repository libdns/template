# hostinger for `libdns`

This package implements the libdns interfaces for the [Hostinger API](https://docs.hostinger.com/api-reference/endpoints)

## Authenticating

To authenticate, you need to generate a key [here](https://hpanel.hostinger.com/api).

## Example

Here's a minimal example of how to get all your DNS records using this `libdns` provider

```go
package main

import (
	"context"
	"fmt"
	"os"
	"text/tabwriter"

	"github.com/pbergman/libdns-provider"
	"github.com/libdns/hostinger"
)

func main() {
	var x = &hostinger.Provider{
		ApiToken:  "<SECRET_API_KEY>",
	}

	zones, err := x.ListZones(context.Background())

	if err != nil {
		panic(err)
	}

	var writer = tabwriter.NewWriter(os.Stdout, 0, 0, 1, ' ', tabwriter.Debug)

	for _, zone := range zones {
		records, err := x.GetRecords(context.Background(), zone.Name)

		if err != nil {
			panic(err)
		}

		for _, record := range provider.RecordIterator(&records) {
			_, _ = fmt.Fprintf(writer, "%s\t%v\t%s\t%s\n", record.Name, record.TTL.Seconds(), record.Type, record.Data)
		}

	}

	_ = writer.Flush()
}
```

## Debugging

This library provides the ability to debug the request/response communication with the API server.

To enable debugging, simply set the `debugging` property to `true`:
```go
	var x = &hostinger.Provider{
        ApiToken:  "<SECRET_API_KEY>",
		DebugLevel: provider.OutputDebug,
    }

	zones, err := provider.ListZones(context.Background())

	if err != nil {
		panic(err)
	}

	records, err := provider.GetRecords(context.Background(), "example.nl")
```

```shell
........................
[c] GET domains/v1/portfolio HTTP/1.1
[c]
[s] HTTP/2.0 200 OK
[s] Access-Control-Allow-Origin: *
[s] Alt-Svc: h3=":443"; ma=86400
[s] Cache-Control: no-cache, private
......
[s] 
[s] [{"id":...
```

This will by default write to stdout but can set to any `io.Writer` by also setting the `DebugOut` property. 

```go
	var x = &hostinger.Provider{
        ApiToken:  "<SECRET_API_KEY>",
		DebugLevel: provider.OutputDebug
        DebugOut:   log.Writer(),
    }
```

## Testing

This library comes with a test suite that verifies the interface by creating a few test records, validating them, and then removing those records. To run the tests, you can use:

```shell
API_TOKEN=<TEST_TOKEN> go test
```

Or run more verbose test to dump all api requests and responses: 

```shell
API_TOKEN=<TEST_TOKEN> DEBUG=<1|2|3> go test -v 
```

