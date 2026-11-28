[English](README.md) | 日本語

# ムームードメイン用の [`libdns`](https://github.com/libdns/libdns) プロバイダー

[ムームードメイン](https://muumuu-domain.com/) API v2 を使う [libdns](https://github.com/libdns/libdns) プロバイダーです。
`RecordGetter`・`RecordAppender`・`RecordSetter`・`RecordDeleter`・`ZoneLister` を実装しており、
Caddy のモジュールから（ACME の DNS-01 認証に）使うことを想定しています。

依存は Go の標準ライブラリと `github.com/libdns/libdns` だけです。

## 使い方

```go
p := &muumuu.Provider{APIToken: os.Getenv("MUUMUU_PAT")}

recs, err := p.AppendRecords(ctx, "example.com.", []libdns.Record{
	libdns.TXT{Name: "_acme-challenge", Text: "token"},
})
```

コンストラクタはありません。`new(Provider)`（または構造体リテラル）で作り、`APIToken` を設定してください。
トークンは呼び出しのたびに読みます。トークンが空のとき、どのメソッドも API を呼ばずにエラーを返します。

## 設定

| フィールド | JSON のキー | 説明                                                                 |
| ---------- | ----------- | -------------------------------------------------------------------- |
| `APIToken` | `api_token` | ムームードメイン API v2 の個人アクセストークン（PAT）。必須。下を参照。 |

API のベース URL を変える公開の設定はありません。トークンを意図しない宛先へ送らないための仕様です。

### 環境変数

プロバイダー自身は環境変数を読みません。構造体のフィールドで設定してください。
次の環境変数は live 試験（[試験](#試験)を参照）だけが使います。

| 変数               | 説明                                                                         |
| ------------------ | ---------------------------------------------------------------------------- |
| `MUUMUU_PAT`       | live 試験が認証に使う PAT。                                                   |
| `MUUMUU_TEST_ZONE` | live 試験が使う、アカウント内のドメイン（例: `example.com`）。                 |

### トークン（PAT）

ムームードメインのコンソールで、次の権限を持つ個人アクセストークン（PAT）を作ってください。

- `domains:read`
- `dns:read`
- `dns:write`

**PAT には有効期限があります。** トークンが無効、期限切れ、または権限不足というエラーで要求が失敗し始めたら、
新しいトークンを発行して設定を更新してください。
API の上限は、認証済みで 1 時間あたり 1,000 リクエストです。

## 注意点

- **TTL は 3600 秒に固定です。** API は他の値を受け付けません。入力レコードの TTL は無視し、
  返り値には API が返す TTL（3600 秒）が入ります。同じ理由で、削除や Set の比較でも TTL は見ません。
- **`SetRecords` はアトミックではありません。** 途中で失敗すると、ゾーンの状態は不定です
  （`libdns.AtomicErr` は返しません）。新しい値を先に足し、古い値を後で消します。
  CNAME と ALIAS は 1 つの名前に 1 つしか値を置けないため、既存のレコードを `PATCH` で書き換えます。
  1 つの名前に 2 つ以上の CNAME（または ALIAS）の値を渡すとエラーです。
- **同じターゲットで優先度だけ違う MX は持てません。** API は、同じ名前・同じターゲットで優先度だけが違う
  MX を 2 つ持てません（`POST` は 409 を返します）。そのため `SetRecords` は `PATCH` で優先度を書き換え、
  `AppendRecords` はその旨を伝えるエラーを返します。
- **対応するレコード型。**
  - 読み取り: A・AAAA・CNAME・MX・TXT・NS は、型別の libdns の構造体で返します。
    ALIAS・SRV・CAA は `libdns.RR` で返します（SRV と CAA は API の値をそのまま保ちます）。
  - 書き込み（`AppendRecords`・`SetRecords`）: A・AAAA・CNAME・MX・TXT・NS・ALIAS。
    他の型は、API を呼ばずにエラーを返します。
- **ホスト名。** CNAME・NS・MX・ALIAS のターゲットは、末尾ドット付きで返し（libdns の慣例）、
  API へは末尾ドットを外して送ります。
- **`AppendRecords`** は、既存のレコードを変更しません。同じ名前・型・値のレコードが既にあれば、
  エラーにせず既存のレコードを返すので、ACME の再試行が失敗しません。
  途中で失敗した場合、作成済みのレコードは残し、エラーと一緒に返します。
- **`DeleteRecords`** は、名前が一致し、型と値も一致するレコードを消します。入力の型や値が空なら
  「何でもよい」の意味です。したがって、型と値を両方空にした入力は、その名前の全レコードが対象です
  （libdns の契約）。名前は必須です。値は加工せずに比べます（TXT の前後の空白も含みます）。
  ただしホスト名は、大文字小文字と末尾ドットを無視して比べます。一致しないレコードは無視します。
- **ゾーンは登録ドメインと完全に一致する必要があります。** トークンで操作できるドメインに無いゾーン
  （例: 委譲されたサブゾーン）はエラーです。親ゾーンを推測しません。
- **並行性。** すべてのメソッドは並行に呼び出しても安全です。同じゾーンへの書き込みは直列化します。
- **再試行。** 429 は、`Retry-After` が 5 秒以下なら、メソッドを問わず 1 回だけやり直します。5xx と接続エラーは、
  GET と DELETE だけ最大 3 回やり直します。この 2 つの失敗では、重複を避けるため POST と PATCH はやり直しません。
  401 と 403 はやり直しません。
- エラー文にトークンは含まれません。ログは出しません。

## 試験

単体試験は `httptest` のモックを使い、アカウントは要りません。

```sh
gofmt -l .
go vet ./...
go test -race ./...
```

実 API に当てる試験は build tag `live` の先にあり、`MUUMUU_PAT` と `MUUMUU_TEST_ZONE` が設定されている
ときだけ動きます。PAT には上の権限が要り、ゾーンはアカウント内のドメインでなければなりません。
試験は `_libdns-test-<乱数>` という名前のレコードを作り、終わったら必ず消します。

```sh
MUUMUU_PAT=... MUUMUU_TEST_ZONE=example.com go test -tags live -run TestLive ./...
```

PAT を GitHub に置かないため、live 試験は CI では回しません。

詳しい仕様は [docs/spec.ja.md](docs/spec.ja.md)、貢献の決まりは [CONTRIBUTING.md](CONTRIBUTING.md) を見てください。

## ライセンス

MIT。[LICENSE](LICENSE) を見てください。
