English | [日本語](spec.ja.md)

# Muumuu Domain provider for libdns: specification

A libdns provider that uses the Muumuu Domain API v2. It is used from a Caddy module (a separate repository, `caddy-dns/muumuu`).

The Japanese version, [spec.ja.md](spec.ja.md), has the same content. Keep the two in sync.

## Target versions

- Go 1.26 (matches the go.mod of Caddy v2.11.9)
- `github.com/libdns/libdns` v1.1.1 (the version Caddy v2.11.9 uses)
- The API client is a small one written with the standard library's `net/http` (`client.go`). The package does not depend on any third-party API client. The only module it depends on is `github.com/libdns/libdns`
- Module path: `github.com/libdns/muumuu`, package name: `muumuu`

## Public API of Provider

```go
type Provider struct {
  // Muumuu Domain API v2 personal access token (PAT).
  // Required permissions: domains:read, dns:read, dns:write.
  APIToken string `json:"api_token,omitempty"`

  // Unexported: the base URL, used by tests to point at an httptest server. Empty means production.
  baseURL string
  // Unexported: per-zone locks, the domain ID cache, the HTTP client and so on.
}
```

- There is no constructor. Caddy creates the provider with `new(Provider)` and fills in `APIToken` after `Provision`. The internal client, maps and locks are created lazily on the first call (`sync.Once` or similar). The token is read from `APIToken` on every call
- `http.DefaultClient` has no timeout, so the provider uses an `http.Client` with a timeout (30 seconds), wrapped by the retry layer (`retryClient`). An earlier context deadline takes precedence

- The provider implements the four interfaces `RecordGetter`, `RecordAppender`, `RecordSetter` and `RecordDeleter`, and checks conformance at compile time (`var _ libdns.RecordGetter = (*Provider)(nil)` and so on)
- It also implements `ZoneLister` (it only has to return every page of `GET /me/domains`)
- There is no public setting to change the base URL, so that the token cannot be sent to an unintended destination
- If `APIToken` is empty, every method returns an error without calling the API

## Behavior confirmed against the real API (measured on production, 2026-11-28)

- Base URL: `https://muumuu-domain.com/api/v2`. Authentication is `Authorization: Bearer <PAT>`
- `GET /me/domains?fqdn=<domain>` is an exact-match search for a domain. A trailing dot also matches. The response is `{"data":[{"id":"MU00000001","fqdn":"example.com","state":"active"}],"meta":{"total":1,"page":1,"page-size":20}}`
- `GET /me/domains/{id}/dns-records` can be paged with `page` and `page-size` (`page-size=100` works). It can be filtered by `type` and `fqdn`, but those filters have not been measured and are not used. A domain has at most 200 records, so fetching everything with `page-size=100` takes two requests
- Shape of a record: `{"id":1234567,"fqdn":"_test.example.com.","type":"TXT","value":"v","ttl":3600,"priority":null}`
  - `fqdn` is an absolute name with a trailing dot
  - The values (hostnames) of CNAME, ALIAS, NS and MX are returned without a trailing dot (for example `aspmx.l.google.com`)
  - The MX priority is in the `priority` field. It is not part of the value
  - The value of a TXT record is the raw string without quotes
- `POST` returns the created record with 201. The TTL is returned as a fixed 3600
- `POST` of an MX with the same name and the same target returns `409 conflict` ("A record with the same fqdn, type, and value already exists") even when only the priority differs. You cannot keep several MX records with different priorities and the same target (measured 2026-11-28)
- TXT records with the same name can coexist if their values differ. `POST` of a record with the same name, type and value returns `409 {"error":{"code":"conflict",...}}`
- `DELETE /me/domains/{id}/dns-records/{record-id}` returns 204. A record ID that has been deleted returns 404 `not_found`
- Error shape: `{"error":{"code":"...","message":"..."}}`
- Rate limit: 1,000 authenticated requests per hour. Beyond that, the API returns 429 with `Retry-After`

## Name conversion

- The input `zone` may or may not have a trailing dot. Internally it is normalized to have one
- libdns record names are relative to the zone (the apex is `@`). Conversion to and from the API's `fqdn` uses `libdns.AbsoluteName` / `libdns.RelativeName`
- Targets of CNAME, NS, MX and ALIAS: values read from the API are returned as absolute names with a trailing dot (the libdns convention). When writing to the API, the trailing dot is removed
  - Measured 2026-11-28: sending a value with a trailing dot is accepted with 201, but it is stored in the form sent (`example.com.`). To match records created in the control panel, the dot is removed before sending
  - The apex `fqdn` can be POSTed in the form `example.com.` (measured). `page-size=100` on `GET /me/domains` also works (measured)

## Domain ID resolution

- `GET /me/domains?fqdn=<zone>` fetches one exact match. With 0 matches, the error says that the domain is not among the domains this token can operate
- If `zone` does not match a registered domain (a delegated subzone, for example), that is an error too (the provider does not guess and write to a parent zone)
- A resolved ID may be cached in the Provider per zone. If the API returns 404, the cache entry is discarded

## Type conversion

- When the API `type` is A, AAAA, CNAME, MX, TXT, NS, SRV or CAA: build `libdns.RR{Name, TTL, Type, Data}`, call `.Parse()`, and return a typed struct (`libdns.Address`, `libdns.TXT`, `libdns.MX` and so on)
  - For MX, `Data` is `"<priority> <target>."` before parsing
  - The value and priority shapes of SRV and CAA have not been measured, so reading them may return `libdns.RR` as-is (Data is the API value unchanged). Writing them is unsupported and is an error
- Types libdns does not know, such as ALIAS, are returned as `libdns.RR`
- Types accepted for writing (Append and Set): A, AAAA, CNAME, MX, TXT, NS, ALIAS. Any other type is an error without calling the API
- When writing MX, put the preference in the `priority` field and only the target in `value`
- The `Text` of a TXT record goes into `value` unchanged (no quotes are added)

## TTL

- The API TTL is fixed at 3600. No TTL is sent when writing (it may be omitted)
- The input TTL is ignored, and the result carries the TTL the API actually returned (3600 seconds). This is stated in the README

## Methods

### GetRecords

- Fetches all pages and converts them (`page-size=100`; the end is decided from `total` in `meta`)
- SOA is not included, because the API does not return it

### AppendRecords

- Sends one `POST` per input. Existing records are not changed
- On a 409 conflict (the same name, type and value already exist), it looks up the matching existing record in the list and puts it in the result instead of returning an error. This keeps leftover ACME challenges from a failed cleanup, or the re-run of a POST whose response was lost, from failing every time. If no match is found, it is an error. If an existing MX has the same target and only a different priority, the error says that the API cannot hold MX records with the same target and different priorities
- CertMagic v0.25.6 requires `AppendRecords` to return exactly one record, and passes that result straight to `DeleteRecords` (`createRecord` and `cleanUpRecord` in `solvers.go`). So exactly one record must be returned per input
- If it fails midway, records already created are not deleted (no rollback). The created ones are put in the result and the error is returned

### DeleteRecords

- Lists the records and, for each input, sends `DELETE` by record ID for every record whose name matches and whose type and value match (a field that is empty in the input is not a condition). An input with the type and value both empty targets every record of that name (the libdns v1.1.1 contract). The name is required, and an empty name is an error. Values are not altered; leading and trailing spaces of a TXT value are part of the value when comparing
- The TTL is always 3600, so it is not compared (stated in the README)
- Names are compared as lowercase absolute FQDNs (with a trailing dot). Targets of CNAME and similar types (including MX targets) are compared lowercase, with the trailing dot aligned on both sides
- Values are compared in the libdns representation (`RR().Data`). For MX, the preference must match too
- Inputs that match nothing are ignored. The result contains only what was actually deleted
- If `DELETE` returns 404 (someone else deleted it first), the record counts as deleted and it is not an error

### SetRecords

- For each (name, type) pair in the input: delete existing records of the same pair whose value is not in the input, and add values that are in the input but not in the zone. A value that already exists is left alone. For MX, if an existing record has the same target and only a different priority, it is rewritten with `PATCH` of the priority instead of POSTing (a POST would return 409)
- Pairs that are not in the input are not touched
- It cannot be atomic. If it fails midway, it returns an error and the state of the zone is undefined (stated in the README). `libdns.AtomicErr` is not used
- Additions come first and deletions after (so the name never becomes empty if a step fails)
- Exception: CNAME and ALIAS allow only one value per name, so adding before deleting is impossible. If there is one existing record and one input, rewrite the value with `PATCH /me/domains/{id}/dns-records/{record-id}`. If there is no existing record, POST. Two or more inputs are an error
- As with DeleteRecords, comparison ignores the TTL, and names are compared as lowercase absolute FQDNs

## Concurrency

- Every method must be safe to call concurrently (verified with `go test -race`)
- Writes to the same zone (Append, Set and Delete) are serialized by a per-zone lock. Different zones may run in parallel

## Retries

- 429 (every method): if `Retry-After` is 5 seconds or less, wait and retry exactly once. If it is more than 5 seconds, return an error
- 5xx and connection errors: only GET and DELETE are retried, up to 3 times, with short intervals (for example 200 ms and 400 ms). POST and PATCH are not retried in this case (to avoid creating duplicates and double updates)
- 401 and 403: not retried. The error says that the token is invalid, expired, or lacks permission
- A canceled context returns immediately

## Errors and logging

- Error messages never contain the token. Of the API response body, only `code` and `message` (and the `details` entries, as field: message) are included
- Nothing is logged (the libdns convention)

## Tests

- Tests run against a mock of the Muumuu API built with `httptest.Server`, so no real account is needed
- Tests that must be included:
  - With two TXT records of the same name, calling DeleteRecords with the value of only one leaves the other
  - DeleteRecords does not delete a record whose name matches but whose type or value differs (when the input has a type and value)
  - DeleteRecords with an empty value deletes everything of that name and type
  - GetRecords across several pages (for example 250 records)
  - Conversion of the MX priority and target, and adding and removing the trailing dot of CNAME targets
  - Conversion of names for the apex (`@`), deep subdomains, wildcards (`*`) and underscore names
  - SetRecords does not touch (name, type) pairs that are not in the input
  - 401, 429, 5xx, invalid JSON and context cancellation
  - Calling AppendRecords concurrently produces no race
  - Error messages do not contain the token
  - The request shape of the HTTP client (headers, path escaping, query) and the reading of error bodies
- Tests against the real API are separated with a build tag (`//go:build live`) and run only when the environment variables `MUUMUU_PAT` and `MUUMUU_TEST_ZONE` are set. They use names of the form `_libdns-test-<random>` and always remove them at the end
- `go vet ./...` and `go test -race ./...` must pass, and the code must be gofmt-formatted
