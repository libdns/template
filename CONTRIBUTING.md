# Contributing

Thank you for helping with this package. The rules below keep the package easy to review and to maintain.

## Writing conventions

- Code comments are written in English. Identifiers are in English too. Every exported identifier has a godoc comment
- Indentation follows `gofmt` (tabs)
- The package depends only on the Go standard library and `github.com/libdns/libdns`. Do not add a third-party dependency without discussing it first. Run `go mod tidy` before committing, so that `go.mod` and `go.sum` stay minimal
- Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `refactor:`, `docs:`, `test:`, `chore:`), written in English
- The license is MIT (author: Yoshinori Ishii). Contributions are accepted under the same license

## Keep both languages in sync

The documentation exists in English and Japanese:

| English           | Japanese             |
| ----------------- | -------------------- |
| `README.md`       | `README.ja.md`       |
| `docs/spec.md`    | `docs/spec.ja.md`    |

When you change one, you must change the other in the same pull request, and the two versions must say the same thing.
The English README is the authoritative one for the package's users.

## Before you open a pull request

All three must pass:

```sh
gofmt -l .          # must print nothing
go vet ./...
go test -race ./...
```

`-race` needs cgo, so use a Debian-based Go image if you run Go in a container (for example `golang:1.26`), not an Alpine one.
CI runs the same three checks (see `.github/workflows/ci.yml`).

## Live tests

The unit tests use an `httptest` mock and need no account. Tests against the real API are behind the `live` build tag
and are not run in CI, because no personal access token (PAT) is stored on GitHub. If your change touches the behavior
visible to the API, run them yourself and mention the result in the pull request.

You need a Muumuu Domain PAT with the permissions `domains:read`, `dns:read` and `dns:write`, and a domain in that account:

```sh
MUUMUU_PAT=... MUUMUU_TEST_ZONE=example.com go test -tags live -run TestLive ./...
```

The test creates records named `_libdns-test-<random>` in the zone and always removes them. Use a domain whose DNS you can
afford to touch, and never commit a token.

---

## 日本語の要約

- コード内のコメントと識別子は英語で書きます。公開する識別子にはすべて godoc のコメントを付けます。インデントは `gofmt` に従います（タブ）
- 依存は Go の標準ライブラリと `github.com/libdns/libdns` だけです。第三者のライブラリを足す前に相談してください。コミットの前に `go mod tidy` を実行します
- コミットメッセージは Conventional Commits で、英語で書きます。ライセンスは MIT です
- `README.md` と `README.ja.md`、`docs/spec.md` と `docs/spec.ja.md` は、必ず両方を同じ PR で直し、中身を一致させてください
- PR の前に、`gofmt -l .`（何も出力しないこと）、`go vet ./...`、`go test -race ./...` を通してください。`-race` には cgo が要るので、コンテナでは Alpine ではなく Debian 系の Go のイメージを使います。CI も同じ 3 つを回します
- live 試験は build tag `live` の先にあり、PAT を GitHub に置かないため CI では回しません。API に見える挙動を変えたときは、自分で実行して結果を PR に書いてください。`domains:read`・`dns:read`・`dns:write` を持つ PAT と、そのアカウントのドメインを用意し、`MUUMUU_PAT=... MUUMUU_TEST_ZONE=example.com go test -tags live -run TestLive ./...` で実行します。試験は `_libdns-test-<乱数>` のレコードを作り、必ず消します。トークンをコミットしないでください
