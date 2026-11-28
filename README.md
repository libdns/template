English | [日本語](README.ja.md)

# Muumuu Domain for [`libdns`](https://github.com/libdns/libdns)

A [libdns](https://github.com/libdns/libdns) provider for the
[Muumuu Domain](https://muumuu-domain.com/) (ムームードメイン) API v2.
It implements `RecordGetter`, `RecordAppender`, `RecordSetter`, `RecordDeleter` and `ZoneLister`,
and is meant to be used from a Caddy module (for ACME DNS-01 challenges).

It depends only on the Go standard library and `github.com/libdns/libdns`.

## Usage

```go
p := &muumuu.Provider{APIToken: os.Getenv("MUUMUU_PAT")}

recs, err := p.AppendRecords(ctx, "example.com.", []libdns.Record{
	libdns.TXT{Name: "_acme-challenge", Text: "token"},
})
```

There is no constructor. Create the provider with `new(Provider)` (or a struct literal) and set `APIToken`.
The token is read on every call, and an empty token makes every method return an error without calling the API.

## Configuration

| Field      | JSON key    | Description                                                                |
| ---------- | ----------- | -------------------------------------------------------------------------- |
| `APIToken` | `api_token` | A Muumuu Domain API v2 personal access token (PAT). Required. See below. |

There is no public setting for the API base URL. This is deliberate, so that the token cannot be sent to an
unintended destination.

### Environment variables

The provider itself does not read any environment variable. Configure it through the struct field.
The variables below are used only by the live test (see [Testing](#testing)):

| Variable           | Description                                                              |
| ------------------ | ------------------------------------------------------------------------ |
| `MUUMUU_PAT`       | The PAT the live test authenticates with.                                |
| `MUUMUU_TEST_ZONE` | A domain in your account (for example `example.com`) the live test uses. |

### Token (PAT)

Create a personal access token (PAT) in the Muumuu Domain console with these permissions:

- `domains:read`
- `dns:read`
- `dns:write`

**PATs expire.** If requests start failing with an error saying the token is invalid, expired, or lacks permission,
issue a new token and update the configuration.
The API allows 1,000 authenticated requests per hour.

## Caveats

- **TTL is fixed at 3600 seconds.** The API does not accept other values. The TTL of input records is ignored,
  and returned records carry the TTL the API reports (3600 seconds). For the same reason, TTL is not compared
  when deleting or setting records.
- **`SetRecords` is not atomic.** If it fails midway, the state of the zone is undefined
  (`libdns.AtomicErr` is never returned). New values are added before old ones are removed.
  CNAME and ALIAS allow one value per name, so an existing record is updated in place with `PATCH`;
  passing two or more CNAME (or ALIAS) values for one name is an error.
- **No two MX records with the same target and different priorities.** The API cannot hold two MX records
  with the same name and target but different priorities (`POST` returns 409). `SetRecords` therefore
  changes the priority with `PATCH`, and `AppendRecords` returns an error that says so.
- **Supported record types.**
  - Read: A, AAAA, CNAME, MX, TXT, NS are returned as typed libdns structs.
    ALIAS, SRV and CAA are returned as `libdns.RR` (SRV and CAA keep the API's value as-is).
  - Write (`AppendRecords`, `SetRecords`): A, AAAA, CNAME, MX, TXT, NS, ALIAS. Other types return an error
    without calling the API.
- **Hostnames.** Targets of CNAME, NS, MX and ALIAS are returned with a trailing dot (libdns convention)
  and sent to the API without one.
- **`AppendRecords`** never changes existing records. If an identical record (same name, type and value)
  already exists, the existing record is returned instead of an error, so ACME retries do not fail.
  If a call fails midway, records that were already created are kept and returned along with the error.
- **`DeleteRecords`** deletes records whose name matches and whose type and value match; an empty type or
  value in the input means "any". So an input with the type and value both empty targets every record
  of that name (the libdns contract). The record name is required. Values are compared as-is
  (including leading and trailing spaces in TXT), except that hostnames are compared case-insensitively and
  without a trailing dot. Records that do not match are ignored.
- **Zones must match a registered domain exactly.** A zone that is not one of the domains the token can operate
  (for example a delegated subzone) is an error; the provider does not guess a parent zone.
- **Concurrency.** All methods are safe for concurrent use. Writes to the same zone are serialized.
- **Retries.** 429 is retried once for every method if `Retry-After` is 5 seconds or less. 5xx responses and connection errors
  are retried up to 3 times for GET and DELETE only; for these two failures POST and PATCH are not retried, to avoid duplicates.
  401 and 403 are not retried.
- Error messages never include the token. No logs are written.

## Testing

Unit tests use an `httptest` mock and need no account:

```sh
gofmt -l .
go vet ./...
go test -race ./...
```

Tests against the real API are behind the `live` build tag and run only when `MUUMUU_PAT` and
`MUUMUU_TEST_ZONE` are set. The PAT needs the permissions listed above, and the zone must be a domain in the
account. The test creates records named `_libdns-test-<random>` and always removes them:

```sh
MUUMUU_PAT=... MUUMUU_TEST_ZONE=example.com go test -tags live -run TestLive ./...
```

Live tests are not run in CI, because no PAT is stored on GitHub.

See [docs/spec.md](docs/spec.md) for the detailed specification and [CONTRIBUTING.md](CONTRIBUTING.md)
for contribution rules.

## License

MIT. See [LICENSE](LICENSE).
