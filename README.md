netsite.dk for [`libdns`](https://github.com/libdns/libdns)
=======================

This package implements the [libdns interfaces](https://github.com/libdns/libdns) for
[netsite.dk](https://www.netsite.dk/), allowing you to manage DNS records, for example
to solve ACME DNS-01 challenges in [Caddy](https://caddyserver.com/).

> **Status: beta.** Built against the Netsite API v1.0.0-beta.1 ([docs](https://api.netsite.app)),
> which is a developer preview that may change without notice.

## Authenticating

Create an API key on [netsite.app](https://netsite.app/account/api-keys) (Account > API keys)
and set it as `APIToken`. Pick the permission by use:

- **Certificate renewal**: enough for ACME DNS-01 challenges (Caddy). It can only write TXT
  records at `_acme-challenge` names.
- **Manage**: needed for any other record changes.

## Example configuration

```go
p := &netsite.Provider{
	APIToken: "your-api-key",
}

records, err := p.GetRecords(ctx, "example.com.")
```

Optional fields:

```go
p := &netsite.Provider{
	APIToken:   "your-api-key",
	BaseURL:    "http://localhost:8080", // default: https://api.netsite.app
	HTTPClient: &http.Client{Timeout: 10 * time.Second}, // default: 30 second timeout
	UserAgent:  "myapp/1.0", // default: libdns-netsite (+https://github.com/libdns/netsite)
}
```

`BaseURL` is mainly for tests, such as pointing the provider at a fake API.

## Behaviour

- Supports `GetRecords`, `AppendRecords`, `SetRecords`, `DeleteRecords` and `ListZones`.
- Each write is one read of the zone and one batch request, so it costs one request of the
  API's write budget (30 per 5 minutes). Rate-limit answers are retried after the wait the API asks for.
- `SetRecords` and `DeleteRecords` send the zone serial they read. If the zone changed in the
  meantime, nothing is written and the error wraps a `*netsite.Error` with `Code`
  `DNS_ZONE_CHANGED`. They don't retry; call again if you want to.
- Batches are **not atomic**: on any other error, some changes may have been applied.
- `AppendRecords` of a record that already exists is not an error.
- `DeleteRecords` treats empty `Type`, `TTL` and `Data` as wildcards.
- Netsite keeps one TTL per record set (name and type): writing a record with a TTL changes
  the TTL of the other records of its set. TTLs are clamped to 60–86400 seconds; a TTL of 0
  leaves the set's TTL (3600 for a new set).
- Supported types: A, AAAA, CNAME, MX, TXT, SRV, NS, CAA. Netsite's URL redirects are
  returned by `GetRecords` as `libdns.RR` with type `URL`.
- DNSSEC: `GetRecords` returns every record the API lists (all but SOA); records of other
  types, DNSSEC ones included, come back as `libdns.RR`. Writing them is not supported: the
  API only accepts the types above.
- IDN zones must be given in punycode (`xn--...`).

## Code layout

| File | Contents |
|------|----------|
| `provider.go` | The `Provider` type and the libdns methods (read, then one batch write). |
| `models.go`   | API wire types and conversion to and from libdns records. |
| `client.go`   | The HTTP calls: list zones, read a zone, batch writes; error handling and retries. |
| `*_test.go`   | Unit tests, against an in-memory imitation of the API (`fake_test.go`). |
| `libdnstest/` | Separate module with integration tests against the real API. |

## Testing

Unit tests (no network):

```sh
go test ./...
```

Integration tests against a real zone. They only create and delete records they made
themselves (`_acme-challenge.libdns-test`, and `test-*` for the full suite):

```sh
cd libdnstest
cp .env.example .env   # fill in key and zone
set -a && source .env && set +a && go test -v
```

In VS Code, `.vscode/settings.json` points the Go extension at the same `.env` file. Without
the variables, the integration tests are skipped.

`TestACMEChallenge` works with a Certificate renewal key. Set `NETSITE_FULL_SUITE=1` to also
run the official libdns test suite, which needs a Manage key.
