# go-iap-bridge

IAP（Identity-Aware Proxy）の背後に直接配置されていない Application が、IAP の認証認可結果を用いて Principal（認証された主体）を確立するための最小骨格。

中核は MCP SDK と HTTP router に依存しない。bearer token を固定の HTTPS endpoint に提示し、その endpoint が返す IAP 署名付き assertion を検証して Principal を返す。

> 状態: 骨格。公開 API は初期案であり、変更されうる。設計正本は [design-ir.yaml](design-ir.yaml)。
>
> この文書は、**目標設計**と**現実装**を区別して記述する。現実装との差は「[現実装との差](#現実装との差)」節と design-ir の `observations`（`obs.impl-*`）に列挙する。

## 公開 API

```go
import (
    iapbridge "github.com/kamichidu/go-iap-bridge"
)

bridge, err := iapbridge.New(ctx, iapbridge.Config{
    Endpoint: "https://verify.example.com/",                                 // IAP 保護の検証 endpoint（固定、https）
    Audience: "/projects/PROJECT_NUMBER/locations/REGION/services/SERVICE",  // その endpoint の IAP resource に対する assertion の aud
})

p, err := bridge.Authenticate(ctx, bearer)
// 成功: p.Subject, p.Email が検証済み assertion の sub と email。
// 失敗: p は零値。err は errors.Is(err, iapbridge.ErrRejected) または errors.Is(err, iapbridge.ErrUnavailable)。
```

| 名前 | 内容 |
|---|---|
| `Config{Endpoint, Audience}` | 検証 endpoint の URL と、assertion の aud として期待する値。 |
| `New(ctx, config)` | config を検証する。endpoint には接続しない。 |
| `Bridge.Authenticate(ctx, bearer)` | bearer を提示し、assertion を検証して `Principal` を返す。 |
| `Principal{Subject, Email}` | 検証済み assertion の `sub` と `email`。 |
| `Error{Kind, Reason, EndpointStatus}` | 失敗の種類、固定の理由コード、endpoint の HTTP status（記録用）。`Unwrap` で `Kind` を返す。 |

呼び出し元は `ctx` に期限を設定する。`Authenticate` に固定のタイムアウトはない。

## システムの責務と関係

このシステムには、ライブラリの外側にある主体が複数ある。各責務は正確に一つの帰属先（owner）を持つ。ライブラリが実装するのは Bridge と Assertion Endpoint の責務だけである。

| 責務（design-ir ID） | 帰属先 |
|---|---|
| 利用者の本人認証（`resp.user-authentication`） | Google OAuth（利用者は `actor.user`） |
| アクセストークンの発行（`resp.token-issuance`） | Google OAuth |
| アクセストークンの取得と更新（`resp.token-acquisition-refresh`） | OAuth Client（Bridge は関与しない） |
| 提示された bearer の評価（`resp.presented-credential-evaluation`） | IAP |
| 保護リソースへのアクセス認可（`resp.resource-access-authorization`） | IAP / IAM。OAuth は本人確認のみ |
| IAP 署名 assertion の発行とヘッダ付与（`resp.assertion-issuance`） | IAP |
| assertion ヘッダ値の本文としての返却（`resp.assertion-return`） | Assertion Endpoint（`assertion` package。値は検証しない） |
| bearer の固定 endpoint への提示（`resp.bearer-presentation`） | Bridge（redirect を追従しない） |
| assertion の検証（V4–V12）（`resp.assertion-verification`） | Bridge |
| Principal の確立と失敗の Rejected / Unavailable 分類（`resp.principal-establishment`） | Bridge |
| 信頼境界の配置（P1–P4）の設定と維持（`resp.trust-boundary-configuration`） | 配置者（運用者）。ライブラリは検証しない |
| IAP の programmatic access の許可と IAM の設定（P5、`resp.credential-acceptance-configuration`） | 配置者（運用者）。ライブラリは検証しない |
| アクセストークン要求の scope の指定（P6、`resp.token-scope-request`） | OAuth Client。ライブラリは検証しない |
| 提示 bearer の受理と assertion の発行（`req.iap-acceptance`、`resp.presented-credential-evaluation`） | IAP / IAM |
| PRM の広告（任意、P7）（`resp.discovery-advertisement`） | Application |
| RFC 9728 metadata 文書と challenge の生成（`resp.metadata-and-challenge`） | 本骨格の `oauthresource` package |
| HTTP status への写像と logging（`resp.http-status-and-logging`） | Application |
| 業務権限の判定と業務処理（`resp.business-authorization`） | Application |

実行時の流れ（design-ir の `flow`。順序は relation の `step` で表す）:

1. 利用者が Google で本人認証を受ける（本骨格の対象外）。
2. Google がアクセストークンを発行し、OAuth Client が受け取る。
3. OAuth Client が `Authorization: Bearer` を付けて Application へ要求を送る。
4. Application が `Authenticate(ctx, bearer)` を呼ぶ。
5. Bridge が固定 https endpoint へ GET を送り、bearer を提示する（redirect を追従しない）。
6. IAP が bearer を評価し、IAM でアクセスを判定する。
7. IAP が許可した要求だけが backend へ転送され、`x-goog-iap-jwt-assertion` が付与される。拒否された場合の応答 status（401/403）の意味は未確定である（`open.iap-status-meaning`）。
8. endpoint が assertion を 200 の本文で返す。ヘッダが無い場合は endpoint 自身が 401 を返す。
9. Bridge は IAP の公開鍵で assertion を検証する（V4–V12）。
10. Bridge は Principal または Error を Application へ返す。
11. Application が業務権限を判定し、処理する。

MCP、MCP client、Tunnel、Cloud Run は中核設計の前提ではない。OAuth Client の例として MCP client を挙げるのみである。

## 配置条件（P1–P7）

配置条件は三つに分ける。いずれもライブラリは検証せず、配置者と Application が保証する。

### 信頼境界の成立条件（P1–P4）

| ID | 条件 | 根拠 |
|---|---|---|
| P1 | `Endpoint` の URL は IAP で保護されたリソースを指す。endpoint への要求は IAP を経由して backend に届く。 | IAP の一般機能（公式文書で確認） |
| P2 | endpoint へ到達する経路は IAP 経由のみで、IAP を経ない直接到達の経路がない。 | 推論（未検証）。`open.ingress-iap-only-evidence` |
| P3 | `Audience` は、IAP が `Endpoint` を保護するリソースについて assertion の `aud` に設定する値（product 別の形式）と完全に一致する。 | 公式文書で確認（aud の形式） |
| P4 | `Endpoint` の URL は、P3 の IAP リソースで保護された endpoint の URL である。両者の対応は配置者が設定する。 | 設定上の対応。自動の導出規則は確認していない |

### IAP の受理条件（P5–P6）

P5 と P6 は、IAP が提示 bearer を受理するための条件である（`req.iap-acceptance` を支える）。Bridge の検証条件ではなく、Principal 確立の条件でもなく、G の合成項でもない。不成立は IAP の拒否として観測され、Rejected になる。

| ID | 条件 | 帰属 | 根拠 |
|---|---|---|---|
| P5 | IAP の programmatic access で、提示 access token を取得した OAuth client が許可されており、利用者（または service account）が当該リソースへの IAP アクセスを IAM で許可されている。 | 運用者（IAP と IAM の設定） | 公式文書で確認（許可リストと IAM）。カスタム client の運用は PoC の観測 |
| P6 | 提示 access token は `openid` と `email` の scope を含む。 | OAuth Client（トークン要求の scope） | 公式文書で確認（sharing-oauth-clients） |

### 任意の discovery 補助機能の適合条件（P7）

| ID | 条件 | 根拠 |
|---|---|---|
| P7 | Application が Protected Resource Metadata（PRM）を広告する場合に限り、PRM の `resource` 値は保護リソース識別子と完全に同一である。PRM を広告しない場合、この条件は適用されず、Bridge の成立に影響しない。 | RFC 9728 §3.3（MUST） |

PRM を広告しない構成でも Bridge は成立する。拒否（Rejected）は正常なシステム動作であり、P7 の違反や不使用を意味しない。

### 識別子の対応（自動束縛しない）

| 識別子 | 意味 | 設定上の対応 | 検証 |
|---|---|---|---|
| OAuth client ID | 提示 access token を取得した client の ID。IAP の許可リストの対象 | P5。Bridge は client ID を読まない | なし（IAP が判定。PoC の専用 OAuth client 拒否実験 は未完了） |
| IAP resource | endpoint を保護する IAP リソースの識別子 | P1、P4 | なし |
| Assertion audience（`Config.Audience`） | assertion の `aud` として期待する値 | P3。IAP resource の aud 形式と一致させる | Bridge は受理時に完全一致を検査する（V6） |
| PRM resource | Application が広告する保護リソースの識別子（MCP endpoint の URL） | P7。RFC 9728 §3.3 | なし（Bridge の入力ではない） |
| Endpoint URL（`Config.Endpoint`） | bearer を提示し assertion を受ける固定 URL | P1、P4 | URL の形式（https、userinfo と fragment を拒否。V2） |

これらの間に自動の導出や束縛はない。PRM resource と Assertion audience は別の識別子であり、一致を主張しない。Access Token が特定の resource 向けに発行されたことも、この骨格では検証しない（`open.resource-binding`）。

## ライブラリが検証する条件（V1–V12）

各検証条件は一つの意味だけを持つ。aud と exp は一度だけ記述する。根拠の種類（標準、公式、ソース、project 判断）を区別する。

| ID | 条件 | 根拠 |
|---|---|---|
| V1 | bearer が RFC 6750 §2.1 の b64token に一致しない場合、送信せず拒否する。 | RFC 6750 §2.1（ABNF を確認） |
| V2 | bearer は `Endpoint` の https URL にだけ送る。userinfo と fragment を含む構成を拒否し、redirect を追従せず、環境変数の proxy を用いない。 | project 判断（bearer の漏えい防止。標準の必須要件ではない） |
| V3 | endpoint の応答が 200 で、本文が空でなく 16 KiB 以下の場合にだけ assertion として扱う。 | project 判断 |
| V4 | assertion の JWS alg は ES256 である。署名検証の前に、他の alg を拒否する。 | header の alg は ES256（公式）。idtoken が RS256 を別の鍵で受理するため、事前に拒否する（idtoken のソース確認）。 |
| V5 | assertion の署名が IAP 公開鍵（JWK URL `https://www.gstatic.com/iap/verify/public_key-jwk`、kid 一致）で検証できる。検証は idtoken に委譲する。 | 公式（JWK URL と kid）。委譲はソース確認 |
| V6 | idtoken が検証した `aud` は `Config.Audience` と完全一致する。`Config.Audience` は空でない（構成の検査）。aud が IAP の値として正しいことは P3 の保証であり、ライブラリは検証しない。 | project 判断（完全一致は idtoken の挙動） |
| V7 | assertion の `exp` が過去でない。skew は加えない。検査は idtoken に委譲する。 | 公式（exp は Must future）。委譲はソース確認 |
| V8 | assertion の `iss` が `https://cloud.google.com/iap` と一致する。 | 公式（Must） |
| V9 | assertion の `iat` が存在し、現在時刻に 30 秒の許容を加えた値より未来でない。 | 公式（Must past、skew 30 秒） |
| V10 | `exp − iat` が 10 分 + 2 × 30 秒以下である。 | 公式は maximum lifetime を事実として記載。上限としての強制は project 判断 |
| V11 | assertion の `sub` が空でない。 | project 判断。公式は sub を「使用する」値とし、必須とはしない |
| V12 | assertion の `email` が空でない。 | project 判断。公式は email を「使用する」値とし、必須とはしない。旧 PoC 文書の「IAP が email を必須とする」は現行の公式文書では確認できず、誤記として扱う |

## 保証（G）

**G**: Principal が返された場合、次が成立する。(a) V1–V12 がすべて満たされる。(b) その assertion は、この呼び出しで提示された bearer を `Endpoint` の IAP が評価した結果として返されたものである。(c) 利用者の本人性は Google OAuth の範囲、業務権限は Application の範囲であり、この保証に含まれない。

G は次の合成である（design-ir では `req.system-guarantee` が以下に `depends_on` する）。

1. 信頼された経路の条件: P1–P4（`pre.tb-*`）。
2. IAP の受理: 提示 bearer を IAP が受理し assertion を発行したこと（`req.iap-acceptance`）。P5–P6 はこの受理を支える条件である。
3. Bridge の確立: V1–V12 がすべて満たされ、endpoint の応答がこの呼び出しで得られたこと（`req.principal-establishment`。V1–V12 に `depends_on` する）。

P5–P6 は G の合成項ではない。P7 も G に含まれない。

- **Bridge 単独では G を実現しない。** Bridge が実現するのは 3 である（`design.bridge`）。1 と 2 は配置と IAP に依存する。
- **配置の記録は G を実現しない。** `design.placement-record` は、信頼境界の配置条件（P1–P4）と IAP の受理条件（P5–P6）の文書記録であり、実行や検証ではない（`req.role-separation`）。P1–P6 の実行は運用者と OAuth Client の設定（`resp.trust-boundary-configuration`、`resp.credential-acceptance-configuration`、`resp.token-scope-request`）が担う。記録は実行を証明せず、実行の記録は P1–P6 の成立を保証しない。
- P1 または P2 が成立しない場合、V1–V12 が満たされても、Principal が提示 bearer の IAP 受理に由来することは保証されない。assertion は要求に束縛されず、寿命内で再利用されうるため、IAP 以外の経路から得られた有効な assertion が返されうる（推論）。配置条件の違反は「必ず Principal が確立されない」を意味しない。

**非保証**（`req.system-non-guarantee`）: 別 client の bearer の拒否（`open.cross-client-isolation`）、PRM resource と token 対象の束縛（`open.resource-binding`）、MCP 仕様の full compliance（`open.mcp-compliance`）、assertion の要求非束縛による再利用の排除（`open.assertion-replay`）、IAP の 401/403 の原因の判定（`open.iap-status-meaning`）、業務権限。

## 失敗の意味論

**Rejected**: 提示資格情報の拒否が Bridge により判定または観測されたこと（`req.rejected-semantics`）。対象は、(a) Bridge が形式不正と送信前に判定した bearer（V1）、(b) endpoint が 401 または 403 を返したこと（`EndpointStatus` に記録）。assertion の検証失敗は含まない。

(b) は拒否の観測であり、資格情報の不正、アクセス拒否、設定の誤りのいずれであるかを観測から断定しない。Rejected を一律に 401 `invalid_token` へ写像しない。利用側は `Error` の `EndpointStatus` により 401 と 403 を区別して写像してよいが、その区別を原因の断定として扱わない（`req.status-mapping-by-application`）。ライブラリは新しいエラー体系を設けない。

**Unavailable**: 信頼できる認証認可結果を得られなかったこと（`req.unavailable-semantics`）。対象は、endpoint に到達できない、200 以外の非拒否応答（3xx を含む）、不正な本文、IAP 鍵の取得失敗、および返却 assertion の検証失敗（V4–V12 の違反）。

返却 assertion の破損や検証基盤の異常は、元の資格情報の拒否を意味しない。検証に失敗した assertion は、提示資格情報が拒否されたことの証拠ではない。

**Principal**: `Authenticate` は、V1–V12 がすべて満たされ、かつ endpoint の応答がこの呼び出しで得られた場合にのみ Principal を返す。それ以外は零値を返す（`req.principal-establishment`）。

| 理由コード | 分類 |
|---|---|
| `bearer_malformed`（V1） | Rejected |
| `endpoint_unauthorized`（endpoint が 401/403） | Rejected |
| `endpoint_request_failed`（ctx のキャンセルを含む） | Unavailable |
| `endpoint_status_unexpected`（3xx を含む非 200） | Unavailable |
| `endpoint_response_invalid`（V3） | Unavailable |
| `key_set_unavailable` | Unavailable |
| `assertion_algorithm_unsupported`（V4） | Unavailable |
| `assertion_invalid`（V5–V7） | Unavailable |
| `issuer_mismatch`（V8） | Unavailable |
| `issued_at_invalid`（V9） | Unavailable |
| `lifetime_exceeded`（V10） | Unavailable |
| `subject_missing`（V11） | Unavailable |
| `email_missing`（V12） | Unavailable |

目標と現実装は一致する（design-ir の `req.unavailable-semantics`、`req.rejected-semantics` に対応）。

HTTP status への写像と logging は Application の責務（`design.application-mapping`）。[examples/mcp](examples/mcp/main.go) の写像は次のとおり（`req.challenge`）。資格情報なし: 401、challenge あり、error なし。形式不正（Bridge が送信前に判定）: 401、challenge あり、`error="invalid_token"`。endpoint の 401: 401、challenge あり、error なし。endpoint の 403: 403、challenge あり、error なし。Unavailable: 503、challenge なし。理由コードは固定文字列で、bearer、assertion、応答本文、外部エラーの生の文字列を含まない（`req.failure-classification`）。

## 根拠

根拠の種類は、標準（RFC）、公式（IAP 文書）、ソース（idtoken）、PoC 記録、project 判断に分ける。確認日は 2026-12-28。

| 根拠 | 確認の状態 | 用いた内容 |
|---|---|---|
| [RFC 9728](https://www.rfc-editor.org/rfc/rfc9728.html) §1.2 | 該当節を確認（要約ツールの引用） | 保護リソース識別子は https で fragment を含まない。query は SHOULD NOT（RFC 8707 を引く） |
| RFC 9728 §2 | 確認 | `authorization_servers` は OPTIONAL、`scopes_supported` は RECOMMENDED |
| RFC 9728 §3、§3.1 | 確認 | well-known 接頭辞の連結。host 直後の末尾スラッシュは **MUST** で削除 |
| RFC 9728 §3.3 | 確認 | 値は保護リソース識別子と **MUST** 同一 |
| RFC 9728 §5、§5.1 | 確認 | `resource_metadata` パラメータを定義（MAY）。RFC 6750 を拡張するとの明記はない。他の認証方式にも用いてよいとする |
| [RFC 6750](https://www.rfc-editor.org/rfc/rfc6750.html) §2.1 | 確認 | b64token の ABNF（V1） |
| RFC 6750 §3、§3.1 | 確認（原文を取得） | error の SHOULD は「提示 token を含み認証が失敗した場合」に限る。値は §3.1 のコード。資格情報が無い場合は含めない（SHOULD NOT）。提示 token がアクセスを可能にしない場合は WWW-Authenticate を含める（MUST） |
| [RFC 8707](https://www.rfc-editor.org/rfc/rfc8707.html) §2 | 確認 | token 要求の resource 値は絶対 URI で fragment を含まない（MUST NOT）。認可サーバは audience へ写像してよい。RFC 9728 の識別子とは別の規定 |
| [IAP signed headers](https://docs.cloud.google.com/iap/docs/signed-headers-howto) | 確認（2026-12-28） | ヘッダ名、ES256、iss（Must）、product 別 aud（Must）、iat（Must past）、exp（Must future）、skew 30 秒、maximum lifetime、sub と email（Use this value）、JWK URL（`public_key-jwk`）、LB による除去と迂回時の偽造の記述 |
| [IAP programmatic authentication](https://docs.cloud.google.com/iap/docs/authentication-howto) | 確認（2026-12-28） | access token を `Authorization: Bearer` で用いる。OIDC の aud は IAP の client ID の文脈で記述される。401（aud 不一致、OIDC の場合）の例を確認。403 は code sample の文言のみ |
| [IAP OAuth client sharing](https://docs.cloud.google.com/iap/docs/sharing-oauth-clients) | 確認（2026-12-28） | IAP に必要な scope は openid と email のみ。OAuth は本人確認、資源へのアクセスは IAM |
| idtoken（google.golang.org/api v0.319.0） | ソース確認（PoC 記録） | aud の完全一致、exp（skew なし）、RS256 の受理、鍵取得の失敗の扱い。エラーは型を持たない |
| prior prototype README（prior source snapshot、2026-12-24） | PoC 記録 | 実測の観測。未立証事項の一覧 |

確認の限界: RFC と IAP 文書は要約ツールを経由した引用で、原文との逐語照合はしていない（`design.evidence-record` の evidence。result は inconclusive）。roles/iap.httpsResourceAccessor の role 名は PoC の記載で、公式文書では再確認していない（`open.role-name`）。design-ir の policy は、固定 revision（`c351c75`）の canonical 文書を取得して照合した。

## 現実装との差

目標（design-ir）と現実装（`main` の現コード）の差。前回時点（`7e8962d9e26af30446d08a4ee24321c12b0d3ba4`）の差は射影して解消した。残る差は下表のみ。

### 射影済み（前回時点の差）

| 差（前回時点） | 目標 | 射影 |
|---|---|---|
| assertion 検証失敗の分類 | Unavailable（V4–V12 の違反） | `bridge.go` の Rejected を形式不正と endpoint の 401/403 の 2 理由に限定。他は Unavailable |
| 鍵 JSON の解析失敗、JWS 本体の不正 | Unavailable | 同じ分類規則で Unavailable |
| metadata 位置の末尾スラッシュ | RFC 9728 §3.1 により削除（MUST） | `oauthresource` で `https://host/` の path を空にする |
| 例の status 写像 | 利用側が EndpointStatus により写像。原因を断定しない | 例の写像を上記の規則に変更 |

### 残る差

| 差 | 内容 | 扱い |
|---|---|---|
| endpoint の 401 の error | RFC 6750 §3 の error の SHOULD（提示 token を含む認証失敗）に従わない。原因を断定しないため | 逸脱の範囲は endpoint の 401 に限る（`req.challenge` (c)）。規範として記録済み |

IR の `obs.impl-*`（前回時点）は保持している。射影結果は `obs.proj-*` として記録する。


## 未立証事項

- PRM の resource 識別子と Tunnel 経由の Resource URI の対応、および Access Token の対象束縛（RFC 8707 の資源束縛）。`open.resource-binding`。
- 専用 OAuth client 以外の bearer が IAP で拒否されること（PoC の専用 OAuth client 拒否実験 は未完了）。`open.cross-client-isolation`。
- MCP 仕様の Token Passthrough 禁止への適合性。`open.mcp-compliance`。
- P2（IAP 限定 ingress）の実環境での挙動。`open.ingress-iap-only-evidence`。
- OIDC ID token と access token の経路における aud と OAuth client ID の対応。`open.oidc-vs-access-token`。
- IAP が返す 401 と 403 の意味（資格情報の無効、アクセス拒否、設定の誤り）。`open.iap-status-meaning`。
- assertion の要求非束縛による再利用の受容。`open.assertion-replay`。
- 実環境での P1–P6 の成立。本作業の対象外。`open.placement-verification`。

## 使い方

- [examples/mcp](examples/mcp/main.go): `oauthresource` の metadata と challenge、`iapbridge` の認証、MCP SDK の streamable HTTP handler を組み合わせた最小例。環境変数は同ファイルの冒頭を参照。
- [oauthresource](oauthresource/resource.go): RFC 9728 の metadata 文書と RFC 6750 の challenge を生成する。resource は https の絶対 URI で、fragment を含まないこと（userinfo の拒否は本 project の判断）。

## テスト

```sh
go vet ./...
go test ./... -count=1
go test -race ./... -count=1
```

- `bridge_test.go`: 偽の IAP 鍵配布と ES256 署名の assertion で、Principal が確立されること、各拒否理由で Principal が確立されないこと、外部障害が拒否と区別されること、redirect が追従されないこと、資格情報が error に現れないこと、config の検証。
- `assertion/handler_test.go`: assertion の返却、no-store、ヘッダ無しの 401、非 GET の 405。
- `oauthresource/resource_test.go`: metadata の内容、well-known path、challenge の形式（`ChallengeErrorNone`、`ChallengeErrorInvalidToken`、未知値では error 属性なし）。
- `cmd/iap-assertion/main_test.go`: 成功・拒否・method 不正のアクセスログ、サーバー生成 request ID、JSON 形式、機密値の非露出。path と method は `r.URL.Path` と `r.Method` の値をそのまま記録する。query、body、header、bearer、assertion はログに含めない。
- `examples/mcp/main_test.go`: 認証失敗の写像（形式不正は 401 と `error="invalid_token"`、endpoint の 401 は 401 で `error` を含まない、endpoint の 403 は 403 で challenge を含む）、Challenge の形式（未定義 ChallengeError は error 属性なし）、外部障害の 503。

これらのテストは現実装の挙動を検証する。分類の境界は、Rejected を形式不正と endpoint の 401/403 に限る規則（`bridge_test.go` の拒否表と Unavailable 表）で固定している。

## コンテナ（cmd/iap-assertion）

```sh
docker build -f cmd/iap-assertion/Dockerfile -t iap-assertion:local .
docker run --rm -p 127.0.0.1:8080:8080 iap-assertion:local
```

- multi-stage。ビルド段は `golang:1.26.12-bookworm`、実行段は `gcr.io/distroless/static-debian12:nonroot`。どちらも digest で固定している。digest は prior prototype の値を引き継いだもので、この骨格の作成時に `docker build` が成功することを確認した。
- 実行ユーザーは `65532:65532`。待ち受けは `PORT`（既定 8080）。起動・終了・サーバーエラーと要求ごとの access log を `slog` JSON で出力する。access log は request ID、`r.Method`、status、duration、`r.URL.Path` を記録し、query、body、header、資格情報、assertion は出力しない。起動時は listen address、サーバーエラー時はエラー内容を記録する。request ID はサーバー生成で外部 header を採用しない。

## ライセンス

未決。ライセンスの種類はユーザーが指定しておらず、`LICENSE` ファイルは含めていない。
