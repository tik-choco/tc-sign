# 共通テストベクタ (version 1)

`tc-sign` の Go 実装を基準とし、`@tik-choco/mistsign` (TypeScript) 等の別実装との互換性を確認する JSON データです。Go のソースコードや実行環境に依存せず、ここにある JSON だけで各ケースを実行できます。仕様は [DESIGN.md](../../docs/DESIGN.md) (§1、§2、§7) を参照してください。

## 再生成・検証

リポジトリのルートで実行します。

```sh
just vectors
# just がない場合
go run ./tools/vectorgen

go test ./internal/vectors
go vet ./...
go test ./...
```

`TestGeneratedVectors` は Go で再生成した全 JSON と保存済みの JSON をバイト単位で比較し、`TestReplayVectors` は保存済み JSON を読み直し、各ケースの入力を Go 実装に渡して期待値と比較します。仕様変更が意図したものである場合に限り再生成して差分をレビューしてください。生成時はネットワーク・実際の鍵ストア・現在時刻を使用しません。

## 共通形式

8 ファイルはそれぞれ独立した JSON オブジェクトです。UTF-8、BOM なし、LF、2 スペースのインデント、末尾 LF で保存します（ベクタコンテナ自体は署名対象ではありません）。

```json
{
  "version": 1,
  "category": "stablejson",
  "seedDerivation": "Ed25519 seed = SHA-256(UTF-8(seedLabel)); test keys only",
  "cases": [
    {
      "id": "negative-zero",
      "description": "Negative zero normalizes to zero",
      "input": { "mode": "canonical", "json": "[-0,-0.0,-0e0,0,2.0]" },
      "expected": { "valid": true, "canonical": "[0,0,0,0,2]" }
    }
  ]
}
```

- `version` はベクタ形式の版で、署名文書の `v` とは独立しています。未対応版は拒否してください。
- `category` はファイル名（拡張子を除く）と同じ。ケースは `id`（カテゴリ内で一意）で識別します。`description` は短い説明で、検証の入力ではありません。
- `input` に従って実行し、`expected` を照合します。`verify` 以外のカテゴリは `expected.valid` が成否を表し、失敗時に成功時専用のフィールドはありません。
- `*Base64` は標準 Base64（`+/`、必要な場合 `=` パディング付き）。`rootsBase64` は証明書 PEM ファイルのバイト列を Base64 化した**配列**です。署名文書の内部の `signature` / `sig` だけは Base64URL（パディングなし）です。
- `*Hex` および SHA-256 の出力は小文字の 16 進文字列。`*Ms` は Unix epoch からのミリ秒（整数）。署名時刻・検証時刻は必ず指定値を使用し、ローカルタイムゾーンや実行時刻に置き換えないでください。
- JSON 文字列に格納した署名・失効文書・正規化文字列は、外側の JSON をパースした文字列をそのまま UTF-8 に符号化したバイト列です。内部 JSON をパースして再度 `JSON.stringify` してはいけません（特に署名ファイル生成のバイト比較と不正入力）。
- 生成に使う鍵はすべて公開テスト用です。`seedLabel` の文字列そのもの（改行なし）を UTF-8 として SHA-256 でハッシュし、32 byte を Ed25519 seed にします。秘密鍵や seed の実バイトは保存しません。`verify.json` の `tsaSeedDerivation` は合成 TSA の P-256 秘密スカラーの導出と決定的署名方法を示します。これらの鍵・CA を実運用で使ってはいけません。既存の公開 TSA トークン用の署名は一時鍵で作成済みのものを再利用しています（一時鍵は破棄済み）。

## 各ファイルの構造

### `stablejson.json` — 安定文字列化と入力検査

| フィールド | 型・意味 |
|---|---|
| `input.mode` | `canonical`: UTF-8/サロゲート検査 → JSON パース（binary64）→ 安定文字列化。`signature`: さらに署名文書の全数値トークンを整数表記かつ絶対値 2^53−1 以下に制限する |
| `input.json` | 入力の生 JSON 文字列（通常はこちら） |
| `input.jsonBase64` | 上記の代わりに入力の生バイト列（不正 UTF-8 など） |
| `expected.valid` | 受理できるか |
| `expected.canonical` | 受理された場合の正規化文字列（UTF-8 の内容） |

`canonical` は任意の JSON 値を扱います。`signature` は署名文書の**入力検査・文字列化**だけで、文書型や電子署名の検査は `verify.json` で行います。

### `didkey.json` — Ed25519 did:key

| フィールド | 型・意味 |
|---|---|
| `input.seedLabel` | 鍵導出・DID 生成の場合のラベル |
| `input.did` | DID 解析の場合の入力文字列（`seedLabel` の代わり） |
| `expected.valid` | DID の受理可否 |
| `expected.publicKeyHex` | 受理された場合の公開鍵 32 byte |
| `expected.did` | 受理された場合の DID（公開鍵から復元した表記） |

`small-order-*` と `non-canonical-*` は、形式は正しいが受理してはいけない公開鍵です(位数 1・2・4・8 の点と、y が 2^255−19 以上などの正規でない符号化)。多くの Ed25519 ライブラリはこれらを拒否しないので、DID を読む段階で検査してください。

### `signature.json` — 分離署名の生成

| フィールド | 型・意味 |
|---|---|
| `input.seedLabel` | 署名鍵導出ラベル |
| `input.file.name` / `input.file.dataBase64` | ファイルのベース名 / 内容（空ファイルは空文字列） |
| `input.signedAtMs` | 固定の署名時刻 |
| `input.comment` | 任意コメント。省略と空文字列を区別 |
| `input.grant` | 任意の GrantV1 オブジェクト（`grant` として署名文書に入る）。旧形式の DelegationV1 は書き出さない |
| `input.fromId` | 負例用：鍵から導いた DID を意図的に上書きする（CLI オプションではない） |
| `expected.valid` | 署名生成の成否 |
| `expected.payload` | `signature` 以外の全フィールドの安定文字列化（署名対象バイト列） |
| `expected.signature` | Go の `sign.File` が返す `.tcsig` ファイルの完全な内容。2 スペースのインデントと末尾 LF まで一致させる |
| `expected.timestampDigestHex` | `signature` を含む文書全体を安定文字列化した UTF-8 の SHA-256 |

### `verify.json` — 総合検証

| フィールド | 型・意味 |
|---|---|
| `input.signature` / `input.signatureBase64` | `.tcsig` の生 JSON 文字列 / 不正 UTF-8 の負例用バイト列（いずれか一方）。Grant・旧形式の委任はこの文書内に埋め込み済み |
| `input.file.name` / `input.file.dataBase64` | 実際の対象ファイル名 / 内容 |
| `input.nowMs` | 検証を実行する固定時刻 |
| `input.expect` | 照合する DID（省略なら指定なし） |
| `input.requireTimestamp` | 確認済み時刻証明を必須とするか |
| `input.timestampBase64` | 任意の `.tst`（RFC 3161 TimeStampToken DER） |
| `input.rootsBase64` | 任意の信頼ルート PEM ファイル群（省略ならルート未指定） |
| `input.revocations` | 任意の失効文書の生 JSON 文字列の配列 |
| `input.signers` | 任意の署名者一覧（UTF-8 のテキスト全体）。`""` は空の一覧で、指定なしと異なる |
| `input.signerName` | 任意の署名者の名前（`--name`） |
| `input.states` | 任意の状態記録（StateV1）の生 JSON 文字列の配列 |
| `input.requireState` | Grant の発行者の、`nowMs` の前 24 時間以内の状態記録を必須とするか |
| `input.verifier` | 検証者自身の DID。`to` 付きの Grant は、この DID が含まれるときだけ使える |
| `input.directOnly` | Grant や委任を使った署名を認めない指定 |
| `input.allowLegacyDelegation` | 用途の指定がない旧形式の委任を読む指定。省略（既定）では無効にする |
| `expected.status` | `verified` / `signer-unconfirmed` / `invalid` / `error` |
| `expected.exitCode` | CLI の終了コード（下表） |
| `expected.result` | CLI の `verify --json` と同じ構造の `sign.Result`（コード 0/2 の場合） |
| `expected.diagnostic` | コード 1 の場合の Go エラー文言（参考用） |

| 総合ステータス | 終了コード | 意味 |
|---|---:|---|
| `verified` | 0 | 署名・ファイルが有効で、本人確認済み |
| `signer-unconfirmed` | 0 | 署名・ファイルは有効だが、本人確認の指定なし |
| `invalid` | 2 | 署名または検証条件が無効 |
| `error` | 1 | 不正な失効文書や一覧など、確認を開始/完了できない入力エラー。CLI は `result` の JSON を出力しない |

`result` の主なフィールドは次のとおりです（省略されるフィールドや空配列、空文字列も区別します）。

- `valid`、`signer`（`id`,`leaf`,`root`,`delegated`,`name`）、`identity`（`checked`,`by`）、`signedAt`、`comment`
- `file`（署名時の `name`,`size`,`sha256`、実際の名前と一致するかを表す `nameMatches`）
- `time`（`source`: `self-declared` / `timestamp`、`at`: 判定時刻、`timestamp`: `status`,`digest` および確認済みなら `genTime`,`tsa`、精度があれば `accuracyMs`）
- `grant`（Grant が付いている場合の `valid`、使えない理由コード `reason` など）
- `delegation`（旧形式の委任が付いている場合の `valid`,`legacy`,`iat`,`exp`。`legacy` は常に `true`）、`revocation`、`revocationNotices`
- `notices`、`errors`：Go の CLI が返す日本語の診断メッセージ配列。

TS 側では `expected.diagnostic` と `expected.result.notices` / `errors` の**文言**は無視して構いません。Go は再生成比較と回帰テストのため実際のメッセージを CLI と同じフィールドに記録しています。表示用の `Explanation` 全体は収録しません。`status`、終了コード、`result` の機械可読なフィールドを優先して比較してください（`tsa` は証明書から得られるサブジェクト文字列であり、翻訳文言ではありません）。

### `agreement-grant.json` — 合意での Grant と状態記録

| フィールド | 型・意味 |
|---|---|
| `input.bundle` | 証拠束の生 JSON 文字列。意思表示の `grant` / `stateDigest`、束の `states` を含む |
| `input.nowMs` | 検証を実行する固定時刻 |
| `input.states` | 検証者が持っている状態記録の生 JSON 文字列の配列（束の中のものと合わせて使う） |
| `input.directOnly` / `input.verifier` / `input.signers` / `input.tsaRootsBase64` | 検証者の設定 |
| `expected` | 合意の検証結果。`status`・各票の `eligible` / `exclusions` / `grant` などのコードを比べる |

別用途の Grant（`chat-grant`、`file-sign-grant`）と旧形式の委任（`legacy-delegation`）では、同意が数えられず合意は成立しません。旧形式を読む設定は合意にはありません。

Grant と状態記録そのものの検証は、protocol の共通ベクタ（`internal/grant/testdata/`）で確かめます。

### `delegation.json` — 旧形式の委任の単体検証

`input.delegation` は DelegationV1 オブジェクト、`input.nowMs` は判定時刻、`input.expectedLeaf` は期待する leaf DID（空文字列なら指定なし）。`expected.valid` は `sign.VerifyDelegation` の成否です。単体の委任署名は `v, root, leaf, iat, exp` のみが対象であり、未知フィールドは署名対象ではありません。ただし `.tcsig` 内の委任オブジェクト全体は外側の署名対象です。

### `revocation.json` — 失効文書の単体検証

`input.document` は失効文書の生 JSON 文字列、`expected.valid` は文書の形式・署名・失効項目の検査の成否です。特定の署名にその失効を適用するかは `verify.json` のケースで確認します。

### `timestamp.json` — RFC 3161 の単体検証

| フィールド | 型・意味 |
|---|---|
| `input.tokenBase64` | TimeStampToken (CMS ContentInfo DER、TimeStampResp ではない) |
| `input.rootsBase64` | 任意の PEM ファイル群 |
| `input.digestHex` | 比較する SHA-256 digest 32 byte |
| `input.nowMs` | 固定の検証時刻 |
| `expected.valid` | `timestamp.Verify` の成否 |
| `expected.genTime` | 発行時刻（UTC、RFC 3339、必要な小数秒精度） |
| `expected.accuracyNs` | 精度フィールドが存在するときの精度（ナノ秒）。`verify` の精度はミリ秒へ切り捨て |
| `expected.tsa` | TSA 証明書のサブジェクト（Go `pkix.Name.String()`） |

バイナリは [既存の公開 TSA テストデータ](../../internal/timestamp/testdata/README.md) をそのまま使用しています。`apple` は SHA-1 の拒否用で、対応する証明書を一般の信頼ルートとみなさないでください。単体検証でルート未指定の場合はチェーン/証明書の有効期間だけを検査しません。総合検証ではルート未指定のトークンは**解析自体をせず** `unverified` とします。この 2 つを混同しないでください。

## TypeScript 実装上の注意

- キーは UTF-8 のバイト比較で再帰的にソートし、キー・値を個別に文字列化して連結する必要があります。JS の既定の文字列ソートは UTF-16 順、オブジェクトの列挙・`JSON.stringify` は整数風キーの順序を変えるため、そのままでは一致しません。
- 署名文書はパース**前**に不正 UTF-8、孤立サロゲート、およびリテラルの数値表記を検査してください。JS の `JSON.parse` 後では `1` / `1.0` / `1e0` や重複キーに隠れた不正トークンを識別できません。
- `-0` は `0`。U+2028/U+2029、`<>&` をエスケープせず、Unicode 正規化はしません。署名生成のファイル内容と検証用 payload の比較は UTF-8 のバイト単位で行ってください。
- DID は Ed25519 の multicodec (`ed 01`) + 公開鍵 32 byte を base58btc で表したもの。`signature` / `sig` は厳密なパディングなし Base64URL。
- 使えない Grant（別の用途、期限切れなど）が付いた署名は、署名全体が無効です。leaf の署名へ格下げしません。旧形式の委任も既定では同じで、`allowLegacyDelegation` を指定したときだけ、有効なら root、無効なら leaf の署名として扱います。名前の違いは無効とはせず `file.nameMatches = false` になります。
- 旧形式の委任と署名者一覧の期間は判定時刻 `t` を使用し、境界は包含です。許容時差は 5 分（境界を含む）。Grant の期間は `nbf` の 2 分前から `exp` の手前までで、期限後の猶予はありません。`signedAt` は自己申告であり、確認済み時刻証明があれば `genTime` が判定時刻です。失効前の例外は確認済みの `genTime < revokedAt` に限ります（同時刻は無効）。
- `.tcsig` のタイムスタンプ対象は整形ファイル自体でなく、`signature` を含む文書全体の安定文字列化のハッシュです。ルート証明書はテスト入力に渡したものだけを使用します。証明書の有効期間は `genTime` で検査します。

## 秘密情報検査

ベクタには秘密鍵を入れていません。鍵の seed は公開のラベルから導出するテスト専用のもので、ファイルに入るのは公開 DID、署名、公開 TSA のトークンと証明書、テスト用 TSA の証明書だけです。それでも秘密情報の検査 (Gitleaks の `generic-api-key` や guru の LLM 確認) が公開 `did:key` や Base64 のトークンを資格情報と誤判定することがあります。コミットに使う guru では、誤判定を値ごと、またはファイルの現在の内容に限った例外として `guru allow add` で登録します (例外は利用者の設定に保存され、ベクタを再生成して内容が変わると登録し直しが必要です)。
