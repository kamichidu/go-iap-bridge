# go-iap-bridge

IAP（Identity-Aware Proxy）の背後に直接配置されていない Application が、IAP の認証認可結果を用いて Principal（認証された主体）を確立するための最小骨格。

中核は MCP SDK と HTTP router に依存しない。bearer token を固定の HTTPS endpoint に提示し、その endpoint が返す IAP 署名付き assertion を検証して Principal を返す。

> 状態: 骨格。公開 API は初期案であり、変更されうる。設計正本は [design-ir.yaml](design-ir.yaml)。

## 公開 API

```go
import (
    iapbridge "github.com/kamichidu/go-iap-bridge"
)

bridge, err := iapbridge.New(ctx, iapbridge.Config{
    Endpoint: "https://verify.example.com/",                                 // IAP 保護の検証 endpoint（固定、https）
    Audience: "/projects/PROJECT_NUMBER/locations/REGION/services/SERVICE",  // その endpoint の IAP resource
})

p, err := bridge.Authenticate(ctx, bearer)
// 成功: p.Subject, p.Email が検証済みの主体。
// 失敗: p は零値。err は errors.Is(err, iapbridge.ErrRejected) または errors.Is(err, iapbridge.ErrUnavailable)。
```

| 名前 | 内容 |
|---|---|
| `Config{Endpoint, Audience}` | 検証 endpoint の URL と、その IAP resource。 |
| `New(ctx, config)` | config を検証する。endpoint には接続しない。 |
| `Bridge.Authenticate(ctx, bearer)` | bearer を提示し、assertion を検証して `Principal` を返す。 |
| `Principal{Subject, Email}` | 検証済み assertion の `sub` と `email`。 |
| `Error{Kind, Reason, EndpointStatus}` | 失敗の種類、固定の理由コード、endpoint の HTTP status（記録用）。`Unwrap` で `Kind` を返す。 |

呼び出し元は `ctx` に期限を設定する。`Authenticate` に固定のタイムアウトはない。

### 失敗の意味論

失敗は必ず次のどちらかに分類され、いずれの場合も Principal は確立されない。

| 分類 | 意味 | 理由コード |
|---|---|---|
| `ErrRejected` | 資格情報または assertion が拒否された | `bearer_malformed`、`endpoint_unauthorized`（endpoint が 401/403）、`assertion_algorithm_unsupported`、`assertion_invalid`、`issuer_mismatch`、`issued_at_invalid`、`lifetime_exceeded`、`subject_missing`、`email_missing` |
| `ErrUnavailable` | 検証結果を得られなかった（拒否かどうかは不明） | `endpoint_request_failed`（応答なし。ctx のキャンセルを含む）、`endpoint_status_unexpected`（401/403 以外の非 200、3xx を含む）、`endpoint_response_invalid`（200 だが本文が空・過大・JWS でない）、`key_set_unavailable`（IAP 公開鍵の取得失敗） |

- HTTP status への写像（例: `ErrRejected` → 401 と challenge、`ErrUnavailable` → 503）と logging は利用側の責務。[examples/mcp](examples/mcp/main.go) に一例がある。
- 理由コードは固定文字列で、bearer・assertion・応答本文・外部エラーの生の文字列を含まない。

### 検証の内容

endpoint が返した assertion について、次を検証する。

- alg が `ES256`。署名、kid、`aud` の完全一致、`exp` は [google.golang.org/api/idtoken](https://pkg.go.dev/google.golang.org/api/idtoken) に委譲する（IAP 公開鍵で検証）。
- `iss` が `https://cloud.google.com/iap`。
- `iat` が存在し、未来でない（skew 30 秒）。
- `exp - iat` が 10 分 + 2 × skew（11 分）以下。
- `sub` と `email` が存在する。

## 配置前提（利用側が保証する）

ライブラリは配置を検証しない。次が成り立たない場合、assertion は信頼できる資格情報ではなく、Principal は確立されない。

1. `Endpoint` は IAP の背後に置かれ、ingress が IAP 経由に限定されている。
2. その endpoint は、IAP が付与した `x-goog-iap-jwt-assertion` の値を返す（[cmd/iap-assertion](cmd/iap-assertion) がこの役割を持つ）。
3. `Audience` がその endpoint の IAP resource と一致する。
4. IAM と IAP の programmatic access の設定により、呼び出しを許可する主体を管理している。

assertion は要求に束縛されず、寿命内（最大 11 分）であれば再利用されうる。この受容は利用側の判断事項（[design-ir.yaml](design-ir.yaml) の `open.assertion-replay`）。

## 非目標

この骨格は次を含まない。

- 独自の Authorization Server、token の発行・更新、OAuth callback、credential 管理、認可 policy、session。
- 転送先の要求単位の変更、redirect による資格情報の転送、通信の中継。
- logging 基盤、deploy 手順。
- MCP client、Tunnel、MCP、Cloud Run を前提とする設計。これらは利用例にのみ現れる。

資格情報（bearer と assertion）は永続化、キャッシュ、ログ出力をしない。endpoint への各呼び出しは新しい外向き要求である。

## 検証状況

根拠は prior prototype report の README（prior source snapshot、評価日 2026-12-24）から導出した。本リポジトリでは実環境の試験を行っていない。

PoC で観測された事項（本骨格で再観測していない）:

- Google OAuth の Access Token で IAP を通過し、検証 endpoint が assertion を返し、その署名・iss・aud を検証できた。
- 検証 endpoint 経由の principal 確立が、MCP client から Tunnel を経由した MCP 呼び出しで成功した。

未立証（本骨格の要求にしない）:

- PRM の resource identifier と Tunnel 経由の Resource URI の対応（RFC 9728 §3.3）、および Access Token が当該 resource 向けに発行されたこと（RFC 8707）。
- 専用 OAuth client 以外の bearer が拒否されること（PoC の専用 OAuth client 拒否実験 は未完了）。
- MCP 仕様の full compliance、特に Token Passthrough 禁止への適合。

## 使い方

- [examples/mcp](examples/mcp/main.go): `oauthresource` の metadata と challenge、`iapbridge` の認証、MCP SDK の streamable HTTP handler を組み合わせた最小例。環境変数は同ファイルの冒頭を参照。
- [oauthresource](oauthresource/resource.go): RFC 9728 の metadata 文書と RFC 6750 の challenge を生成する。resource は https の絶対 URI で、userinfo と fragment を含まないこと。

## テスト

```sh
go vet ./...
go test ./... -count=1
go test -race ./... -count=1
```

- `bridge_test.go`: 偽の IAP 鍵配布と ES256 署名の assertion で、Principal が確立されること、各拒否理由で Principal が確立されないこと、外部障害が拒否と区別されること、redirect が追従されないこと、資格情報が error に現れないこと、config の検証。
- `assertion/handler_test.go`: assertion の返却、no-store、ヘッダ無しの 401、非 GET の 405。
- `oauthresource/resource_test.go`: metadata の内容、well-known path、challenge の形式。
- `examples/mcp/main_test.go`: 認証失敗の写像（401 と `error="invalid_token"`、外部障害の 503）。

## コンテナ（cmd/iap-assertion）

```sh
docker build -f cmd/iap-assertion/Dockerfile -t iap-assertion:local .
docker run --rm -p 127.0.0.1:8080:8080 iap-assertion:local
```

- multi-stage。ビルド段は `golang:1.26.12-bookworm`、実行段は `gcr.io/distroless/static-debian12:nonroot`。どちらも digest で固定している。digest は prior prototype の値を引き継いだもので、この骨格の作成時に `docker build` が成功することを確認した。
- 実行ユーザーは `65532:65532`。待ち受けは `PORT`（既定 8080）。

## ライセンス

未決。ライセンスの種類はユーザーが指定しておらず、`LICENSE` ファイルは含めていない。
