[English](spec.md) | 日本語

# ムームードメイン用 libdns プロバイダーの仕様

ムームードメイン API v2 を使う libdns プロバイダー。Caddy のモジュール（別リポ `caddy-dns/muumuu`）から使う。

## 対象バージョン

- Go 1.26（Caddy v2.11.9 の go.mod に合わせる）
- `github.com/libdns/libdns` v1.1.1（Caddy v2.11.9 が使う版）
- API クライアントは標準ライブラリの `net/http` で書いた小さなものを使う（`client.go`）。第三者の API クライアントには依存しない。依存するモジュールは `github.com/libdns/libdns` だけである
- モジュールパス: `github.com/libdns/muumuu`、パッケージ名: `muumuu`

## Provider の公開 API

```go
type Provider struct {
  // ムームードメイン API v2 の個人アクセストークン（PAT）。
  // 必要な権限は domains:read、dns:read、dns:write。
  APIToken string `json:"api_token,omitempty"`

  // 非公開: 試験で httptest のサーバーへ向けるためのベース URL。空なら本番。
  baseURL string
  // 非公開: ゾーンごとのロック、ドメイン ID のキャッシュ、API クライアントなど。
}
```

- コンストラクタは作らない。Caddy は `new(Provider)` で作り、`Provision` の後で `APIToken` を埋める。内部のクライアント・マップ・ロックは最初の呼び出し時に遅延生成する（`sync.Once` 等）。トークンは呼び出しのたびに `APIToken` から読む
- HTTP クライアントは、タイムアウト付きの `http.Client`（30 秒）を、再試行の層（`retryClient`）で包んで使う。`http.DefaultClient` はタイムアウトが無いので使わない。context の期限が先に来ればそちらが効く

- `RecordGetter`・`RecordAppender`・`RecordSetter`・`RecordDeleter` の 4 つを実装し、コンパイル時に適合を検査する（`var _ libdns.RecordGetter = (*Provider)(nil)` 等）
- `ZoneLister` も実装する（`GET /me/domains` の全ページを返すだけで済むため）
- ベース URL を外から変える公開の設定は作らない。トークンを意図しない宛先へ送らないためである
- `APIToken` が空ならどのメソッドも API を呼ばずにエラーを返す

## 実 API で確認済みの挙動（2026-11-28、本番で実測）

- ベース URL: `https://muumuu-domain.com/api/v2`。認証は `Authorization: Bearer <PAT>`
- `GET /me/domains?fqdn=<ドメイン>` はドメインの完全一致検索。末尾ドット付きでも当たる。応答は `{"data":[{"id":"MU00000001","fqdn":"example.com","state":"active"}],"meta":{"total":1,"page":1,"page-size":20}}`
- `GET /me/domains/{id}/dns-records` は `page`・`page-size` でページングできる（`page-size=100` が通る）。`type`・`fqdn` で絞り込める。ただし `fqdn`・`type` の絞り込みは実測していないので使わない。1 ドメインのレコードは最大 200 件のため、`page-size=100` で全件を取っても 2 回で済む
- レコードの形: `{"id":1234567,"fqdn":"_test.example.com.","type":"TXT","value":"v","ttl":3600,"priority":null}`
  - `fqdn` は末尾ドット付きの絶対名
  - CNAME・ALIAS・NS・MX の値（ホスト名）は末尾ドット無しで返る（例: `aspmx.l.google.com`）
  - MX の優先度は `priority` の欄。値に含まれない
  - TXT の値は引用符無しの生の文字列
- `POST` は 201 で作成したレコードを返す。TTL は 3600 固定で返る
- 同じ名前・同じターゲットの MX は、優先度だけが違っても `POST` は `409 conflict`（"A record with the same fqdn, type, and value already exists"）になる。優先度違いの MX を同じターゲットで複数持つことはできない（2026-11-28 実測）
- 同じ名前の TXT は、値が違えば複数作れる。名前・型・値が全部同じものの `POST` は `409 {"error":{"code":"conflict",...}}`
- `DELETE /me/domains/{id}/dns-records/{record-id}` は 204。消した後の ID は 404 `not_found`
- エラーの形: `{"error":{"code":"...","message":"..."}}`
- レート制限: 認証済み 1,000 リクエスト/時。超えると 429 と `Retry-After`

## 名前の変換

- 入力の `zone` は末尾ドットの有無を問わない。内部では末尾ドット付きに正規化する
- libdns のレコード名はゾーンからの相対名（apex は `@`）。API の `fqdn` との変換は `libdns.AbsoluteName` / `libdns.RelativeName` を使う
- CNAME・NS・MX・ALIAS のターゲット: API から読んだ値は末尾ドットを付けて絶対名として返す（libdns の慣例）。API へ書く時は末尾ドットを外して送る
  - 2026-11-28 実測: 末尾ドット付きで送っても 201 で受け付けるが、送った形のまま保存される（`example.com.`）。コントロールパネルで作ったレコードと形をそろえるため、外して送る
  - apex の `fqdn` は `example.com.` の形で POST できる（実測済み）。`GET /me/domains` の `page-size=100` も通る（実測済み）

## ドメイン ID の解決

- `GET /me/domains?fqdn=<zone>` で完全一致を 1 件取る。0 件なら「このトークンで操作できるドメインに <zone> が無い」というエラー
- 委譲サブゾーン等で `zone` が登録ドメインと一致しない場合もエラーにする（親ゾーンへ推測で書き込まない）
- 解決した ID は Provider 内に zone ごとにキャッシュしてよい。API が 404 を返したらキャッシュを捨てる

## 型の変換

- API の `type` が A・AAAA・CNAME・MX・TXT・NS・SRV・CAA の場合: `libdns.RR{Name, TTL, Type, Data}` を組み立てて `.Parse()` し、型別の構造体（`libdns.Address`・`libdns.TXT`・`libdns.MX` 等）で返す
  - MX は `Data` を `"<priority> <target>."` にして Parse する
  - SRV・CAA は API の値と priority の形を実測していないため、読み取りは `libdns.RR` のまま（Data は API の値そのまま）返してよい。書き込みは未対応としてエラー
- ALIAS 等の libdns が知らない型は `libdns.RR` のまま返す
- 書き込み（Append・Set）で受け付ける型: A・AAAA・CNAME・MX・TXT・NS・ALIAS。それ以外は API を呼ばずにエラー
- MX を書く時は `priority` 欄に Preference を入れ、`value` にはターゲットだけを入れる
- TXT の `Text` はそのまま `value` に入れる（引用符を足さない）

## TTL

- API の TTL は 3600 固定。書き込み時は TTL を送らない（省略可）
- 入力の TTL は無視し、返り値には API が返した実際の TTL（3600 秒）を入れる。README に明記する

## 各メソッド

### GetRecords

- 全ページを取得して変換する（`page-size=100`、`meta` の `total` で終わりを判定）
- SOA は API が返さないので含まれない

### AppendRecords

- 入力ごとに `POST` する。既存のレコードは変更しない
- 409 conflict（同じ名前・型・値が既にある）の場合は、一覧から一致する既存のレコードを探して、それを返り値に入れる（エラーにしない）。前回の掃除に失敗して残った ACME のチャレンジや、応答が失われた POST の再実行で、毎回失敗するのを防ぐため。一致するものが見つからなければエラー。MX で同じターゲットの既存が優先度だけ違う場合は、「API は同じターゲットの MX を優先度違いで複数持てない」と分かるエラーにする
- CertMagic v0.25.6 は AppendRecords の返り値がちょうど 1 件であることを要求し、その返り値をそのまま DeleteRecords に渡す（`solvers.go` の `createRecord` と `cleanUpRecord`）。入力 1 件に対して必ず 1 件を返すこと
- 途中で失敗した場合、作成済みのレコードは消さない（ロールバックしない）。返り値に作成済みのものを入れ、エラーを返す

### DeleteRecords

- レコードの一覧を取り、入力ごとに「名前が一致」かつ「型・値が一致（入力側が空の欄は条件にしない）」のレコードを、その record ID で `DELETE` する。型と値を空にした入力は、その名前の全レコードが対象になる（libdns v1.1.1 の契約どおり）。名前は必須で、空ならエラー。値は加工せず、TXT の前後の空白も値の一部として比べる
- TTL は常に 3600 のため比較しない（README に明記）
- 名前は小文字化した絶対 FQDN（末尾ドット付き）同士で比べる。CNAME 等のターゲット（MX のターゲットを含む）は、両側の末尾ドットをそろえ、小文字にして比べる
- 値の比較は libdns の表現（`RR().Data`）同士で行う。MX は Preference も一致を要する
- 一致しない入力は無視する。返り値は実際に消したものだけ
- `DELETE` が 404 を返した場合（他から先に消された）は、消えたものとして扱いエラーにしない

### SetRecords

- 入力の (名前, 型) の組ごとに: 既存の同じ組のレコードのうち入力に無い値のものを消し、入力にあって既存に無い値のものを足す。既に同じ値があるものは触らない。MX は、同じターゲットで優先度だけ違う既存があれば、POST せず `PATCH` で priority を書き換える（POST は 409 になるため）
- 入力に無い (名前, 型) の組には触らない
- アトミックにはできない。途中で失敗したらエラーを返し、ゾーンの状態は不定（README に明記）。`libdns.AtomicErr` は使わない
- 足す処理を先、消す処理を後にする（途中で失敗しても名前が空にならないため）
- 例外: CNAME と ALIAS は 1 つの名前に 1 つしか置けないため、足してから消すことができない。既存が 1 件で入力が 1 件なら `PATCH /me/domains/{id}/dns-records/{record-id}` で値を書き換える。既存が無ければ POST。入力が 2 件以上ならエラー
- 比較は DeleteRecords と同じく TTL を無視し、名前は小文字化した絶対 FQDN で行う

## 並行性

- 全メソッドは並行に呼ばれても安全であること（`go test -race` で確かめる）
- 同じゾーンへの書き込み（Append・Set・Delete）は、ゾーンごとの `sync.Mutex` で直列にする。ゾーンが違えば並行してよい

## 再試行

- 429（全メソッド）: `Retry-After` が 5 秒以下なら待って 1 回だけやり直す。5 秒を超えるならエラー
- 5xx と接続エラー: GET と DELETE だけ、最大 3 回まで短い間隔（例: 200ms、400ms）でやり直す。この場合 POST と PATCH はやり直さない（重複作成と二重更新を避けるため）
- 401・403: やり直さず、「トークンが無効、期限切れ、または権限が足りない」と分かるエラーにする
- context のキャンセルは即座に返す

## エラーとログ

- エラー文にトークンを含めない。API の応答本文のうち `code` と `message` だけを含める
- ログは出さない（libdns の慣例）

## 試験

- `httptest.Server` でムームー API のモックを作り、実アカウントなしで回す
- 必ず含める試験:
  - 同じ名前の TXT が 2 つある状態で、片方の値だけを DeleteRecords すると、もう片方が残る
  - DeleteRecords は、名前だけ一致して型・値が違うレコードを（入力に型・値がある時は）消さない
  - 値を空にした DeleteRecords は、その名前・型のものを全部消す
  - 複数ページ（例: 250 件）の GetRecords
  - MX の priority とターゲットの変換、CNAME ターゲットの末尾ドットの付け外し
  - apex（`@`）、深いサブドメイン、ワイルドカード（`*`）、アンダースコアの名前の変換
  - SetRecords が入力に無い (名前, 型) の組に触らない
  - 401・429・5xx・不正 JSON・context キャンセル
  - 並行に AppendRecords を呼んでも race が出ない
  - エラー文にトークンが含まれない
  - HTTP クライアントの要求の形（ヘッダー、パスのエスケープ、クエリ）とエラー本文の読み取り
- 実 API に当てる試験は build tag（`//go:build live`）で分け、環境変数 `MUUMUU_PAT` と `MUUMUU_TEST_ZONE` がある時だけ動かす。名前は `_libdns-test-<乱数>` を使い、終わったら必ず消す
- `go vet ./...` と `go test -race ./...` が通ること。gofmt 済みであること
