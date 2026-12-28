# mistsign 設計

mistsign は Go 製のファイル電子署名 CLI です。署名鍵は mistl / mistseed と同じ `did:key`(Ed25519)で、mistl のルート DID と紐づけられます。

署名の機能は mistsign に置き、mistl には重ねて実装しない。mistl が受け持つのは本人のルート DID の保管と Grant の発行(`mistl key link-mistsign`)で、mistsign は受け取った Grant を署名に添付する。mistl の `mistl sign` / `mistl verify` は mistsign を呼び出すだけで(mistl の develop、3a82990 以降。それ以前の開発版 0b8bc35 は同じ `.tcsig` v1 を自分で署名・検証した)、時刻証明・失効・署名者の一覧・合意は mistsign だけが扱う。MISTL のルート DID による失効文書は、ルート鍵を持つ mistl が `mistl key revoke` で同じ `tc-sign:revocation` v1 を発行し(ルート鍵は mistl の外に出さない)、mistsign はそれを検証に使う(§7.2)。両者の相互運用は §6 の「mistl との相互運用」で確かめる。CLI の作法(自動判定、既存ファイルを上書きしない、パスワードは対話入力か `--password-file`、日本語メッセージ)は [tik-choco/sera](https://github.com/tik-choco/sera) に合わせます。

## 1. 互換の前提(仕様の正本)

| 項目 | 内容 | 出典 |
|---|---|---|
| DID | `did:key:z` + base58btc(`0xed 0x01` + Ed25519 公開鍵 32 byte)。常に 56 文字。位数の小さい公開鍵と正規でない符号化は拒否(下記) | mistl `src/identity/mod.rs`、mistseed `identity/didKey` |
| 秘密鍵 | PKCS#8 DER を標準 base64(パディングあり)。書き出しは RFC 8410 の seed のみ v1 形式(`302e020100300506032b657004220420` + seed 32 byte)。読み込みは v1 と、公開鍵付き v2(version=1、`[1]` publicKey)の両方を受け付け、v2 の公開鍵が seed から導いた鍵と一致することを確認する | mistl `identity/backup.rs` |
| 鍵文書 (DidIdentity) | `{"did","method":"did:key","keyType":"Ed25519","publicKeyMultibase","privateKeyPkcs8","createdAt"}`。`did` と鍵が一致しない、`method`/`keyType`/`publicKeyMultibase` があって値が違う場合は拒否 | mistseed `DidIdentity`、mistl `validate_document` |
| mistl の鍵の書き出し | `mistl key export` の出力は EncryptedPayload そのもの(IPC の `key.export` 応答 `{did, envelope}` から `envelope` だけを書き出す。mistl の import はトップレベルに `cipherText` があれば暗号化とみなす)。EncryptedPayload は `{"version":1,"algorithm":"AES-GCM","kdf":"PBKDF2-SHA256","iterations":210000,"salt","iv","cipherText"}`(base64 標準、salt 16 byte、iv 12 byte、cipherText は暗号文+GCM タグ)。平文は DidIdentity の JSON。読み込み時は iterations を 100000〜1000000 に制限 | mistl `src/storage/crypto.rs`、`src/cli.rs` `key_export`、`identity/backup.rs` `decode_import` |
| 安定文字列化 | オブジェクトのキーを UTF-16 コード単位順ではなく **バイト順**(Rust の `String` 比較と同じ。BMP 外を含まないキーでは同じ結果)で並べ、空白なし。文字列は JS の `JSON.stringify` と同じ規則で引用(`"` `\\` `\b` `\f` `\n` `\r` `\t`、その他 U+0000〜U+001F は `\u00xx` 小文字 16 進、それ以外は生の UTF-8。`<>&` や U+2028/2029 はエスケープしない)。数値は JS の Number 表記(整数は整数、`-0` は `0`、1e-6 ≤ |x| < 1e21 は最短の小数表記、範囲外は `1e+21` / `1e-7` 形式)。`null` / `true` / `false` はそのまま | mistl `src/wiresign.rs` `stable_stringify` |
| 署名付き wire | `signature` 以外の全フィールドを安定文字列化し、その UTF-8 を Ed25519 で署名、署名は base64url パディングなし。`fromId` は署名者の DID。フィールドの許可リストはない | mistl `wiresign.rs`、mistseed `identity/wire` |
| Grant GrantV1 | 用途(`use`)・操作(`act`)・期限を決めた許可証 `mist-grant`。署名対象は `mist-grant/v1\n` + `sig` を除いた正規 JSON。mistsign での使い方は下記 | protocol `docs/plans/auth/grant.md`、共通ベクタ `internal/grant/testdata/` |
| 状態記録 StateV1 | 本人の端末と失効の一覧 `mist-state`。署名対象は `mist-state/v1\n` + `sig` を除いた正規 JSON | protocol `docs/plans/auth/state.md`、同上 |
| 旧形式の委任 DelegationV1 | `{"v":1,"root","leaf","iat","exp","sig"}`。署名対象は `sig` を除いた安定文字列化(常に `{"exp":…,"iat":…,"leaf":…,"root":…,"v":1}`)。時刻は RFC 3339 のミリ秒・`Z`(`2026-01-01T00:00:00.000Z`)。検証規則 1〜8 は下記 | mistl `identity/delegation.rs`、mistseed `identity/delegation` |

### 弱い公開鍵の拒否

did:key を読む段階(`didkey.ToPublicKey`)で、次の公開鍵を拒否します。署名者・Grant の発行者と使う鍵・失効文書・署名者の一覧・合意の当事者のすべてに同じ検査がかかります。

- 位数の小さい点(位数 1・2・4・8)。1 つの署名が別々の内容で有効になり、署名者が「別の内容に署名した」と主張できるため
- 正規でない符号化(y が 2^255 − 19 以上、または x = 0 で符号ビットが立つもの)。実装によって受け入れるかどうかが分かれるため

乱数から作った通常の鍵は該当しません。曲線上にない値はここでは調べません(どの署名の検証も通らないため)。拒否する値は共通テストベクタの `didkey.json`(`small-order-*`、`non-canonical-*`)と `verify.json`(`small-order-signer`、`small-order-root`)に収録しています。

### Grant(用途を決めた許可)

別の鍵が本人(root)の代わりに署名するには、本人が発行した Grant が要ります。Grant は用途ごとに分かれていて、チャットなど別の用途の Grant では、ファイル署名も合意への同意もできません。

| 用途 | `use` / `act` / `res` | 期間 | 発行者の状態記録 |
|---|---|---|---|
| ファイル署名(`.tcsig`) | `file-sign` / `sign` / `*` | 最長 14 日 | 任意。検証時の前 24 時間以内の記録がなければ「最新の失効は確認していません」と注意を出す。`--require-state` で必須にする |
| 合意の意思表示(同意・拒否・取り下げ) | `agreement` / `accept` / 合意 ID か `*` | 最長 24 時間 | 必須。署名時刻の前 24 時間以内の記録に、署名した鍵が載っていること |

- 期間は判定時刻 t(§7.0)について `nbf` − 2 分 ≤ t < `exp`。期限の後に猶予はない
- 使えない Grant が付いた署名は、署名全体を無効にする。署名した鍵の名義の署名には格下げしない。格下げすると、用途違いの署名が「別の人の有効な署名」として通ってしまうため
- 合意への拒否と取り下げも、操作 `accept` で判定する
- `lim`(使用量の上限)付きの Grant は、使用量を数えられないので拒否する。`to`(使える相手)付きは、検証者が `--verifier` で示した DID がその中にあるときだけ認める
- 状態記録に失効や鍵の引退が載っていれば、時刻証明で失効前の署名と示せるときだけ有効とする

理由コード(`--json` の `grant.reason`)は protocol の定義に従う。

### 旧形式の委任の検証規則(DelegationV1、mistl と同一)

用途の指定がない旧形式です。既定では認めません。過去に署名した `.tcsig` を確かめるときだけ、`verify --allow-legacy-delegation` で次の規則を適用し、結果に旧形式であることを示します。合意にはこの設定がなく、常に数えません。

1. `v` が 1 で、root/leaf/iat/exp/sig が文字列
2. root と leaf が正しい Ed25519 did:key
3. root ≠ leaf
4. iat と exp が RFC 3339 として解釈でき、iat < exp
5. exp − iat ≤ 400 日
6. 基準時刻 t について iat − 5 分 ≤ t ≤ exp + 5 分
7. sig が root の鍵で検証できる
8. 期待する leaf の指定があれば一致する

旧形式には用途を示すフィールドがなく、本人が何のために発行したかを検証者が知る方法がありません。チャット用に渡した鍵の署名と、ファイル署名用に渡した鍵の署名を区別できないので、既定で拒否します。新しく作る署名にも添付しません。

## 2. 署名ファイル `.tcsig`

分離署名(detached)を JSON 1 個で表します。mistseed の `signWireWithDelegation` が作る wire と同じ形なので、ブラウザ側は mistseed の `verifyWire` / `resolveWireSender` でそのまま検証できます。

```json
{
  "type": "tc-sign:signature",
  "v": 1,
  "fromId": "did:key:z6Mk…",
  "file": { "name": "report.pdf", "size": 12345, "sha256": "<小文字16進64桁>" },
  "signedAt": "2026-11-28T03:04:05.678Z",
  "comment": "任意。省略時はフィールド自体を出さない",
  "grant": { "t": "mist-grant", "v": 1, "iss": "<本人の DID>", "aud": "<fromId と同じ>", "use": "file-sign", "…": "…", "sig": "…" },
  "signature": "<base64url パディングなし>"
}
```

- `grant` はリンク済み(§4)のときだけ付けます。`grant` も署名対象に含むため、差し替え・削除すると署名が無効になります。
- `type` と `v` は変えていません。`grant` を知らない古い mistsign は、この署名を「署名した鍵(leaf)の署名」として扱うので、本人の DID を `--expect` で照合すると一致しません。
- 旧形式の `delegation` は読むだけで、書き出しません(§1)。`grant` と `delegation` の両方がある署名は無効です。
- `file.name` は入力のベース名だけ(ディレクトリは含めない)。検証時に名前が違っても失敗にはせず、注意として表示します。
- 書き出しは安定文字列化と同じキー順で、2 スペースインデント + 末尾改行(読みやすさのため。検証は再文字列化するので書式は問わない)。
- 署名ファイルは最大 1 MiB。超える入力は読まずにエラー。
- 外部から読む JSON(署名ファイル・鍵文書・Grant・状態記録)は、解析前に生のバイト列が正しい UTF-8 で、文字列中の `\u` エスケープに孤立サロゲートがないことを確認し、違反は拒否する(Go の `encoding/json` は不正な文字を U+FFFD に置き換えるため、別の文字列が同じ署名対象になるのを防ぐ)。
- 署名ファイル中の数値は、絶対値 2^53−1 以下の整数だけを受け付ける(mistsign が書くのは `v` と `file.size` だけ。小数・指数表記・大きな整数は mistl(Rust)と mistseed(JS)で文字列化が異なるため、どちらとも食い違わないよう拒否する)。

### 検証手順

1. JSON として解析(数値は JS と同じく float64 として扱う)。トップレベルがオブジェクトでなければ失敗
2. `type` = `tc-sign:signature`、`v` = 1、`fromId` が Ed25519 did:key、`signature` が文字列、`file.size` が 0 以上の整数、`file.sha256` が 64 桁の 16 進、`signedAt` が RFC 3339
3. `signature` 以外の全フィールドを安定文字列化し、`fromId` の鍵で署名を検証
4. 対象ファイルを先頭から読み、サイズと SHA-256 が一致すること
5. `signedAt` が検証時の現在時刻 + 5 分より後なら失敗(時刻証明の有無によらない。§7.1)
6. 時刻証明(§7.1)の状態を決め、判定時刻 t を定める(定義は §7.0)。信頼するルート証明書があるのに時刻証明が検査に通らなければ失敗。`--require-timestamp` があり、時刻証明が確認済みでなければ失敗
7. `grant` があれば、**判定時刻 t**、使う鍵 = `fromId`、用途 `file-sign` で Grant を検証する(§1)。通れば署名者を発行者(root)に帰属し、通らなければ拒否理由として記録する。旧形式の `delegation` は、`--allow-legacy-delegation` がなければ拒否理由とする。指定があれば旧形式の検証規則 1〜8 を適用し、通れば root に帰属、通らなければ従来どおり leaf の署名として扱う。どちらも付いていない署名でも、渡された状態記録で署名者の鍵が止められていれば拒否理由とする
8. 失効文書(§7.2)が渡されていれば、該当する失効があるか確認する。該当すれば、時刻証明で失効時刻より前に存在したと示せる署名だけを有効とし、それ以外は失敗。続いて、`--direct-only` があり `grant` か `delegation` が付いていれば失敗(有効か無効かによらない)。最後に、手順 7 の拒否理由があれば失敗
9. `--expect <DID>` があれば、帰属先(Grant が有効なら root、なければ leaf)か leaf のどちらかが一致すること。一致しなければ失敗
10. 署名者の一覧(§7.3)が渡されていれば、合う行があること。なければ失敗。あれば名前を表示する。一覧も `--expect` もなければ「署名者が誰かは確認していない」と表示する

時刻証明がない場合の `signedAt` は署名者の自己申告で、Grant の期限内であることは「署名者がそう申告した」以上を意味しません。この旨を人向けの表示と `--json` の両方に出します(§7.1)。

v=1 の既存の署名ファイルは、新しいオプションを使わなければ従来と同じ判定になります。例外は、手順 5(未来の `signedAt`)で新たに失敗になるものだけです。人向けの表示には注意の行が増えます。`--json` はフィールドの追加だけで、既存のフィールドの意味は変えません。

## 3. 鍵ストア

- 場所: `--keystore <dir>` > 環境変数 `MISTSIGN_HOME`(未設定なら旧名の `TC_SIGN_HOME`) > `os.UserConfigDir()/tc-sign`(旧名のまま。既存の鍵を使い続けるため)。ディレクトリは Unix で 0700
- `identity.json`: 鍵ストアの本体。保存方式を `storage` で区別する。ファイルは一時ファイルに書いて fsync してから rename する 1 回の操作で置き換える。0600、最大 64 KiB

  パスワード方式:

  ```json
  { "type": "tc-sign:keystore", "v": 1, "did": "did:key:z6Mk…", "createdAt": "…", "storage": "password", "key": "<age の ASCII armor>" }
  ```

  `key` は DidIdentity JSON を age の scrypt(パスワード)で暗号化したもの。復号時の work factor 上限は 20(sera と同じ)。`storage` がない従来のファイルも `password` として読む

  キーチェーン方式:

  ```json
  { "type": "tc-sign:keystore", "v": 1, "did": "did:key:z6Mk…", "createdAt": "…", "storage": "keychain" }
  ```

  `key` は持たず、DidIdentity JSON を OS のキーチェーンに保存する(`github.com/zalando/go-keyring` を使用)。service は `mistsign`、account は `<DID>@<鍵ストアディレクトリの絶対パスの SHA-256 先頭 16 桁の小文字16進>`。パスは `filepath.Abs` で正規化し、Windows では小文字に揃える。保存先のディレクトリや OS のユーザーを変えた場合は、移行または鍵の書き出し・取り込みが必要

  どちらの方式でも `did` と `createdAt` はパスワードなしで表示するための平文の写しで、読み出した鍵文書と一致しなければエラー。不明な `storage` は拒否する
- `grant-file-sign.json`・`grant-agreement.json`: リンク済みの Grant(公開情報なので平文)。用途ごとに 1 つ
- `delegation.json`: 以前の版がリンクした旧形式の委任。使わない。残っていて、必要な Grant がリンクされていなければ、署名せずにリンクし直すよう案内する
- `--force` で鍵を置き換えるときは、旧 `identity.json` を `identity.json.bak-<UTC時刻>`、リンク済みの Grant と `delegation.json` も同じ形の名前に退避する(旧 DID 向けなので新しい鍵では使えない)。キーチェーンの旧エントリは削除しない。同じ DID で異なる `createdAt` の鍵文書を再取り込みするときも、退避ファイルから参照されるエントリを上書きしない
- 同時更新の排他には `.lock` を `O_EXCL` で作る。強制終了で残った場合は、エラー文で「他の mistsign が動いていなければ <パス> を削除してください」と案内する
- 保存方式を移行するときも `.lock` を保持する。キーチェーンへの移行は既存の鍵を復号し、キーチェーンへ保存してから `identity.json` を置き換える。パスワード方式への移行はキーチェーンから読み出して新しいパスワードで暗号化し、`identity.json` の置き換えを完了してから旧エントリを削除する。DID・作成日時・リンク済みの Grant は保持する。置き換え後にエントリの削除が失敗した場合は、移行済みで旧エントリが残ったことをエラーとして案内する。同じ DID の鍵を再取り込みしてキーチェーンエントリを共有していた場合は、その DID の退避ファイルもエントリ削除後は参照できなくなる(鍵自体は移行後の `identity.json` に保存されている)
- 鍵文書・Grant・mistl の書き出しファイルなど、取り込む入力はファイル・標準入力とも 64 KiB までしか読まない(超えたらエラー)

## 4. コマンド

オプションは入力パスより前に置きます(sera と同じ `flag` の挙動)。`key storage` のオプションは保存方式の前後どちらにも指定できます。`-` で始まる入力名には `--` を付けます。`sign` `verify` `inspect` `request` `accept` `reject` `withdraw` `bundle` `identity` `timestamp` `key` `help` `version` という名前のファイルは `./sign` のようにパスで指定します。

| コマンド | 動作 |
|---|---|
| `mistsign [-o 出力] [--comment 文] [--password-file F] 入力` | 自動判定。入力が署名ファイルなら検証、それ以外は署名 |
| `mistsign sign [-o 出力.tcsig] [--comment 文] [--no-delegation] [--timestamp] [--tsa URL] [--tsa-roots F] [--password-file F] 入力` | 署名。既定の出力は `<入力>.tcsig`。既存の出力先は上書きしない。`--timestamp` で時刻証明も取得し `<出力>.tst` に保存(§7.1。ネットワークに接続する。URL は `--tsa` か `MISTSIGN_TSA`) |
| `mistsign verify [--sig 署名ファイル] [--expect DID] [--signers F] [--name 名前] [--timestamp-file F] [--require-timestamp] [--direct-only] [--tsa-roots F] [--revocations F ...] [--state F ...] [--require-state] [--verifier DID] [--allow-legacy-delegation] [--json] 入力` | 検証。入力が `.tcsig` なら対象は末尾の `.tcsig` を除いたパス。入力が通常ファイルなら署名は `--sig` か `<入力>.tcsig`。時刻証明は `--timestamp-file` か、なければ `<署名ファイル>.tst` を読む。`--state` は Grant の発行者の状態記録、`--require-state` はそれを必須にする指定、`--allow-legacy-delegation` は旧形式の委任を読む指定(§1)。`--direct-only` は Grant や委任を使った署名を認めない。ネットワークには接続しない(§7) |
| `mistsign inspect [--json] 署名ファイル` | 対象ファイルを読まずに署名ファイルの中身を表示する。形式と電子署名(署名ファイル自身との一致)は確かめ、壊れていれば終了コード 2。対象ファイルとの一致・時刻証明・失効・本人確認は確かめない。Grant は、署名者が申告した署名日時でファイル署名に使えるかを表示する |
| `mistsign request --to DID [--to DID ...] [--terms 文] [--purpose 用途] [--ttl 期間] [--media-type 種類] [-o 出力] 入力` | 署名依頼。mistsign の `docs/AGREEMENT.md` の提案 `mistsign:agreement` v1(未署名)を `<入力>.msagreement` に書き出し、合意 ID を表示する。当事者は自分(`requester`、proposer)と `--to`(`signer`)、成立条件は `{"mode":"roles","required":{"signer":<人数>}}`、`timePolicy` は `self-declared-ok`。条件は既定で対象ファイル(`{"mode":"subject","subjectId":"document"}`)、`--terms` で inline の text/plain。用途の既定は `mistsign:contract`。nonce は 16 byte の乱数。正規化は stablejson(§1)で、mistsign の §3.1 の例の合意 ID と一致することをテストで確かめる |
| `mistsign accept\|reject\|withdraw [--comment 文] [--no-delegation] [--state F] [--password-file F] [--keystore D] [-o 出力] 提案` | 提案への意思表示に署名し `<提案から .msagreement を除いたもの>.msdecision` に書き出す(§10)。署名前に提案の内容を標準エラーに表示し、提案と同じ場所に対象ファイルがあれば size と sha256 を照合して不一致なら署名しない。自分の DID が当事者なら直接署名、そうでなく、用途が `agreement` のリンク中の Grant の発行者が当事者なら、Grant を添付して party=発行者。このとき発行者の状態記録を `--state` で渡す。期限後は拒否 |
| `mistsign bundle [--revocations F ...] [-o 出力] 提案\|束 [意思表示 ...] [束 ...]` | 証拠束 `.msbundle` を作る、または束を合成する(§10) |
| `mistsign verify [--decision F ...] [--signers F] [--revocations F ...] [--state F ...] [--tsa-roots F] [--expect 合意ID] [--require-timestamp] [--require-content] [--direct-only] [--json] 提案\|束` | 合意の検証(§10)。`--direct-only` は Grant を使った意思表示を数えない。入力が合意の文書(拡張子 `.msagreement` / `.msbundle` / `.msdecision`、または JSON の `type`)なら `.tcsig` の検証の代わりにこちらを使う(自動判定でも同じ)。対象は入力と同じ場所のファイル(Subject の `name`)と照合する。終了コードは formed なら 0、検証を完了できない(error)なら 1、それ以外は 2 |
| `mistsign identity [--json]` | 自分の DID を表示する(`key show` と同じ内容) |
| `mistsign timestamp [--tsa URL] [--tsa-roots F] [-o 出力] 署名ファイル` | 既存の署名ファイルに時刻証明を取得して `<署名ファイル>.tst` に保存(§7.1)。`--digest` を付けると取得せず、対象ハッシュを 16 進で表示する |
| `mistsign key revoke --leaf DID [--at 時刻] [--reason 文] [--from 既存の失効文書] [-o 出力] [--password-file F]` | 自分の鍵を root として、leaf に出した許可を失効させる失効文書を書き出す(§7.2)。`-o` 省略時は標準出力 |
| `mistsign key generate [--force] [--storage auto\|keychain\|password] [--password-file F]` | 新しい鍵を作成。既に鍵があればエラー(`--force` で既存を退避して作り直す(§3)) |
| `mistsign key show [--json]` | DID、作成日時(不明なら省略)、保存方式、リンク中の root と有効期限を表示。パスワード不要。JSON では `storage` に `keychain` または `password` を出力 |
| `mistsign key did` | DID だけを 1 行で出力(スクリプトや `mistl key link-mistsign` が使う) |
| `mistsign key import [--force] [--storage auto\|keychain\|password] [--password-file F] [--import-passphrase-file F] ファイル\|-` | 鍵の取り込み。形式は自動判定: (a) DidIdentity JSON(mistseed / tc-storage)、(b) `mistl key export` の EncryptedPayload(トップレベルに `cipherText`。互換のため `{did, envelope}` の形も受け付け、その場合は `did` と鍵の一致を確認。パスフレーズは対話入力か `--import-passphrase-file`)、(c) mistl の `key.pkcs8.b64`(base64 の PKCS#8 1 行)。取り込み後は指定された保存方式で保存 |
| `mistsign key export [-o 出力] [--password-file F] [--export-passphrase-file F]` | `mistl key import` で読める EncryptedPayload(平文は seed のみ v1 の PKCS#8 を持つ DidIdentity)を書き出す。パスフレーズは 8 文字以上、対話時は 2 回入力。`-o` 省略時は標準出力 |
| `mistsign key storage keychain\|password [--password-file F]` | 保存方式を移行(§3)。`keychain` へは既存のパスワード、`password` へは新しいパスワードを指定する。既にその方式なら案内を表示して終了 |
| `mistsign key link ファイル\|-` | Grant 1 個(または `mistl key delegate` が出力する `{"grants":[…]}`)を用途ごとのファイルに保存。使う鍵が自分の DID で、用途が `file-sign` か `agreement` で、いま有効なことを確かめる。1 つでも使えなければ何も保存しない。旧形式の委任は拒否する |
| `mistsign key unlink` | リンク済みの Grant と旧形式の委任を削除 |
| `mistsign key delegate --leaf DID [--ttl 7d] [--password-file F]` | 自分の鍵を root として、leaf にファイル署名用(`file-sign`)の Grant を発行し、JSON を標準出力へ。期間は 1〜14 日。合意用の Grant は、状態記録を管理している mistl だけが発行する |
| `mistsign version` / `help` | |

### 自動判定

1. 名前の末尾が `.tcsig`(大文字小文字を区別しない)の通常ファイル → 検証(壊れていてもエラーにし、再署名しない。sera の `.sera` と同じ考え方)
2. 先頭 1 MiB 以内で JSON として読め、`type` が `tc-sign:signature` → 検証
3. それ以外の通常ファイル → 署名
4. ディレクトリ・シンボリックリンク・特殊ファイルはエラー(署名対象は通常ファイルのみ)

実行前に判定した操作(`署名:` / `検証:` とパス)を標準エラーに出します。自動判定のときも、署名なら `--timestamp` / `--tsa`、検証なら §7 の検証オプションを受け付けます。

### 署名時の Grant

- `file-sign` の Grant がリンクされ、現在時刻で有効なら自動で付ける。`--no-delegation` で付けない
- 期限切れなど使えない Grant や、旧形式の委任だけがあるときは、署名せずエラーにする。`mistl key link-mistsign` でリンクし直すか、`--no-delegation` を使うよう案内する。黙って Grant なしで署名すると、本人の署名のつもりで別の名義の署名を渡してしまうため
- 残り 24 時間未満なら警告を出して署名する

### 保存方式とパスワード

`key generate` / `key import` では `--storage` の既定値を `auto` とする。`--password-file` が指定されていれば `password`、なければ OS のキーチェーンへの保存を試す。Secret Service がないなど保存できない場合は標準エラーに案内を出して `password` に切り替える。`keychain` を明示した場合は保存できなければエラー、`password` を明示した場合は従来方式で保存する。

署名、Grant の発行、鍵の書き出しでは、`storage=keychain` なら鍵ストア用パスワードは要求しない(`--password-file` の指定も無視する)。エントリの欠落や読み込みエラーは原因を案内し、パスワードへの切り替えはしない。インポート元・エクスポート先の暗号化用パスフレーズは鍵ストアの保存方式とは別に必要となる。

パスワード方式は sera の規則に揃えます: 対話端末では表示せずに入力(新規作成・パスワード方式への移行時は 2 回)。端末がなければ `--password-file` が必須。ファイルは最大 4096 バイト、末尾の改行 1 個(LF / CRLF)だけ除去、空は不可。パスワードをコマンド引数で受け取る機能は作らない。インポート / エクスポートのパスフレーズも同じ規則(`--import-passphrase-file` / `--export-passphrase-file`)。

### 出力と終了コード

- `0`: 成功(検証では署名が有効)
- `1`: 使い方・入出力・鍵の誤りなどのエラー
- `2`: 検証の結果、署名が無効(改ざん・ファイル不一致・`--expect` 不一致・署名者の一覧にない・未来の `signedAt`・時刻証明の不一致や欠落(`--require-timestamp`)・失効)
- 検証結果は人向けの表示(署名者と一覧の名前、本人確認の有無、Grant の発行者・用途・期間、署名日時と時刻の根拠、失効、コメント、ファイル名の差異の注意)。`--json` で `{"valid":bool,"signer":{"id","leaf","root"?,"delegated","name"?},"identity":{"checked":bool,"by":[...]},"signedAt","time":{"source","at","timestamp"?},"revocation"?,"comment"?,"file":{"name","size","sha256","nameMatches"},"grant":{"valid":bool,"reason"?,…}?,"delegation":{"valid":bool,"legacy":true,"iat","exp"}?,"errors":[...]}`(追加分の詳細は §7.4)
- 人向けの表示(エラーを含む)では、文書や署名ファイルから読んだ自由な文字列とファイルのパスを `internal/visible` の `Text` に通す。制御文字、書式文字(ZWJ と ZWNJ を除く)、行区切りは `<U+XXXX>` に置き換え、改行の後の行には `  | ` を付ける。`--json` の値は変えない

## 5. ソース構成

モジュール名は `github.com/tik-choco/tc-sign`。CLI を `cmd/tc-sign` に置き、ロジックを `internal` 以下に責務ごとに分けます。

| パッケージ / ファイル | 内容 |
|---|---|
| `cmd/mistsign/main.go` | 引数解析とコマンド振り分け、usage、version、入出力 |
| `internal/didkey/didkey.go` | base58btc(依存なしで実装。デコード前に長さ 56 を確認)、did:key ⇔ 公開鍵、共有する鍵の型 |
| `internal/stablejson/stablejson.go` | 安定文字列化(JS 互換の文字列・数値表記) |
| `internal/agreement/` | `mistsign:agreement` v1(提案・意思表示・証拠束・検証・合成)の Go 実装。署名依頼の提案の作成(`proposal.go`)を含む。詳細は §10 |
| `internal/envvar/` | 環境変数 `MISTSIGN_*` の読み込み(未設定なら旧名 `TC_SIGN_*`) |
| `internal/sign/wire.go` | wire の署名・検証 |
| `internal/grant/` | GrantV1 と StateV1 の読み取り・検証、ファイル署名用の Grant の発行。`granttest/` はテストと共通ベクタ用の発行 |
| `internal/sign/grant.go` | Grant と状態記録の検査を `.tcsig` の検証につなぐ部分、拒否理由の文言 |
| `internal/sign/delegation.go` | 旧形式の DelegationV1 の検証(発行は互換テスト用)、期間の表記の解析 |
| `internal/sign/sign.go` | 署名ファイルの作成・検証、ファイルのハッシュ |
| `internal/keystore/pkcs8.go` | PKCS#8 v1/v2 の読み込み、v1 の書き出し |
| `internal/keystore/envelope.go` | tc-storage / mistl の EncryptedPayload(PBKDF2-SHA256 + AES-256-GCM)。標準ライブラリの `crypto/pbkdf2` を使う |
| `internal/keystore/keystore.go` | 鍵ストアの読み書き(保存方式の判定、age scrypt)、Grant の保存 |
| `internal/keystore/keychain.go` | OS のキーチェーンの読み書き(go-keyring)、アカウント名の生成 |
| `internal/keystore/storage.go` | 鍵ストアの保存方式の移行 |
| `internal/keystore/password.go` | パスワード入力(sera の `readPassword` を移植) |
| `internal/jsoninput/jsoninput.go` | 入力サイズの制限、JSON の文字・数値の検査 |
| `internal/fileio/fileio.go` | 排他的・アトミックなファイル書き出し |
| `internal/timestamp/` | RFC 3161 の要求の作成・送信(`request.go`)、TimeStampToken の検証(`verify.go`、CMS / TSTInfo の解析は `encoding/asn1`)、信頼するルート証明書の読み込み(`roots.go`。組み込みのルートは持たない) |
| `internal/sign/revocation.go` | 失効文書の作成・検証、署名への適用 |
| `internal/sign/signers.go` | 署名者の一覧の読み込みと照合 |
| 各パッケージの `*_test.go` | ロジックのテスト。CLI の動作を含むテストは `cmd/mistsign` に置く |

署名処理は鍵ストアに依存せず、鍵の型は `didkey.Identity` で共有します。

CLI のビルド・インストールはリポジトリのルートディレクトリで実行します。

```powershell
go build -o mistsign.exe ./cmd/mistsign
go install ./cmd/mistsign
```

直接依存は `filippo.io/age`、`golang.org/x/term`、`github.com/zalando/go-keyring` とします。

## 6. テスト

- **互換ベクタ**(mistl のテストからそのまま転記。TypeScript 実装が生成した値)
  - mistl `src/wiresign.rs` の固定 DID: DID と公開鍵の往復が一致すること(値は `internal/sign/compat_test.go` に転記)
  - 署名・Grant の発行の確認には、テスト内で作るダミー鍵を使う
  - mistl `src/wiresign.rs` の 6 件の wire / 期待ペイロード / 署名: 安定文字列化が期待ペイロードと一致し、署名が検証できること(数値・日本語・エスケープ・入れ子・null を含む)
  - mistl `src/identity/delegation.rs` の TS 署名済み委任(root は上記の DID。leaf・iat・exp・sig の値は `internal/sign/compat_test.go` に転記)が 2026-02-01 で有効、期間外・改ざん・leaf 不一致で無効
- **mistl との相互運用**(`cmd/mistsign/mistl_interop_test.go`、データは `testdata/mistl-interop/`): 実際の mistl で作った `mistl sign` の署名と、`mistl key delegate` の旧形式の委任を link した mistsign の署名を、`--expect`・`--signers`(`root` 行)で mistl のルート DID に帰属させて検証し、対象の改ざんで終了コード 2 になること。委任は旧形式なので、既定では無効、`--allow-legacy-delegation` で以前の結果になること、合意の同意は常に数えないことも確かめる。逆方向(mistsign の署名を `mistl verify` で検証)はデータ作成時に手元で確かめる
- PKCS#8: v1(seed のみ)と v2(公開鍵付き)の両方を読めること、v2 の公開鍵が違えば拒否
- エンベロープ: 暗号化→復号の往復、誤パスフレーズ、iterations 範囲外、salt/iv 長の誤りを拒否
- 署名→検証の往復(空ファイル、日本語名、バイナリ、複数 MiB)、Grant 付き・なし、`--expect`(root / leaf / 他人)
- 改ざん: ファイル 1 byte 変更、署名ファイルの各フィールド変更、`grant` の削除・差し替え、署名の切り詰め → 終了コード 2
- 自動判定: `.tcsig` の検証、拡張子を変えた署名ファイルの検出、壊れた `.tcsig` がエラーになり署名されないこと
- 既存出力を上書きしないこと、`key generate` が既存鍵を壊さないこと
- 鍵ストア: 誤パスワード、平文の DID・作成日時と鍵の不一致、旧形式の読み込み、不明な保存方式の拒否
- キーチェーン: パスワード入力なしでの鍵の生成・署名・検証、`auto` のフォールバック、`--password-file` 指定時の保存方式、エントリ欠落・読み込み失敗、両方向の移行と DID・Grant の保持、`--force` で旧エントリが残ること
- `key export` → `key import` の往復(DID が保たれる)
- 時刻証明(§7.1): テスト内で作るダミーの CA と TSA(`crypto/x509` で生成)で発行したトークンについて、あり・なし・改ざん、3 つの状態(なし・未確認・確認済み)の表示と `--json`、`--tsa-roots` と `MISTSIGN_TSA_ROOTS`、`--require-timestamp`。脆弱になりやすい 4 つの検査は、それぞれ専用のテストで「検査を外すと通ってしまう入力」が拒否されることを確かめる
  - 検査 1(ハッシュ): 署名ファイルの署名対象を変えたもの、messageImprint を別の値にして署名し直したトークン、ハッシュ方式が SHA-1 のトークン、messageDigest 属性が eContent と合わないトークン。逆に、署名ファイルの改行を CRLF にしたものやインデントを変えたものは、対象ハッシュが変わらず確認済みのままであること
  - 署名属性の符号化し直し: 受け取った `[0]` の先頭のタグだけを `0x31` に置き換えること、並べ替えないこと(DER の順に並んでいない署名属性に署名したトークンが通り、並べ替えたバイト列では通らないこと)を専用のテストで確かめる
  - 対応外の方式(SHA-1、RSA 1024 bit、Ed25519 の TSA など)のトークンを拒否すること
  - 検査 2(拡張鍵用途): EKU なし、EKU が critical でない、timeStamping に加えて別の用途を持つ証明書で発行したトークン
  - 検査 3(チェーン): 信頼していないルートの TSA、トークン内の証明書だけで自己完結した偽の TSA、ESS 署名証明書属性がないか別の証明書を指すトークン
  - 検査 4(発行時刻): TSA の証明書の期限が切れた後に検証しても、期限内の genTime なら有効。genTime が証明書の有効期間の外なら無効(現在時刻が期間内でも)
  - 実在の TSA が発行したトークンを 2 つ以上の TSA 分、公開情報としてテストデータ(`internal/timestamp/testdata/`)に置き、オフラインで解析・検証できること(実在の CMS の符号化との互換確認)。同じトークンを `openssl ts -verify` でも確認し、結果が一致することを手元で確かめる
- 判定時刻(§7.0)の 4 つの場合: A(確認済みで T を使う)、B(時刻証明なし・未確認で `signedAt` を使う)、C(`signedAt` が T + 5 分を超えて後なら無効。ちょうど 5 分は有効)、D(`signedAt` が T よりずっと前でも無効にせず T で判定する)を、Grant の期限・一覧の期間・失効のそれぞれで同じ時刻が使われることと合わせて確かめる
- 期限後の偽装: Grant の期限後に作られ、`signedAt` を期限内に偽った署名が、時刻証明ありなら root に帰属しない(`--expect root` で終了コード 2)、時刻証明なしなら自己申告として表示され `--require-timestamp` で終了コード 2
- 未来の `signedAt`: 現在 + 5 分以内は有効、超えたら終了コード 2
- 失効(§7.2): 失効前の時刻証明付き署名は有効、失効後の時刻証明付き署名と時刻証明なし・未確認の署名は終了コード 2、別の root の失効文書は適用されない、Grant なしで署名した失効済みの鍵には注意が出て有効のまま、失効文書の改ざん・署名者の不一致は終了コード 1、複数の失効文書で最も早い失効時刻が使われる、`key revoke --from` の引き継ぎ、`mistl key revoke` の試作が発行した失効文書(testdata/mistl-interop)の形式・署名の検証と改ざんの検出、mistl の委任を添付した署名に別の root の失効が適用されないこと、`mistl key link-mistsign` → `mistl sign` で作った署名が同じ root の `mistl key revoke` の失効文書で無効(終了コード 2)になること
- 署名者の一覧(§7.3): 一覧にある署名者は名前を表示、一覧にない署名者は終了コード 2、`root` 行で Grant を受け取った leaf の署名が同じ名前になること、`root` のない行では Grant 付きの署名が合わないこと、`valid-after` / `valid-before` の境界、`types`(省略時は `tc-sign:signature` だけ)、`--name`、引用符とコメント、不明なオプションは終了コード 1、一覧も `--expect` もないと未確認の注意
- 検証の中核は現在時刻を引数で受け取り、テストは固定の時刻で行う。テストはネットワークに接続しない(TSA への要求は `httptest` のサーバーで確認)
- テストは `t.TempDir()` と `MISTSIGN_HOME` / `--keystore` を使い、利用者の実際の設定ディレクトリに触れない。キーチェーンは `keyring.MockInit()` / `keyring.MockInitWithError()` を使い、実際の OS キーチェーンには触れない。scrypt はテストでは時間がかかるので、テスト用に work factor を下げる仕組み(パッケージ変数)を用意してよい

## 7. 信頼の土台(時刻証明・失効・署名者の一覧)

想定する利用者(個人・フリーランス・業務委託・小さな会社と、その人たちが動かす AI エージェント)では、次の 2 点が問題になります。mistsign は「誰が出したか」「改ざんされていないか」を示す道具で、第三者が発行元を確認する仕組みは持ちません(契約締結用の電子署名サービスの代わりにはしない)。

- leaf 鍵(特にエージェントの鍵)は漏れやすい。漏れた鍵で `signedAt` を過去に偽れば、Grant の期限後も「期限内の署名」を作れてしまう
- 検証する側が署名者と面識がなく、DID の文字列だけでは誰の署名か判断できない

### 7.0 方針

- **Mist エコシステムに準拠する。** `.tcsig` の形式・安定文字列化・wire の署名方法・DelegationV1 は変えない。新しく作る署名付きの文書(失効文書)も、Mist の署名付き wire(`fromId` + `signature`、`signature` 以外の全フィールドを安定文字列化して Ed25519)とし、`type` は `tc-sign:<種類>`、`v` は 1、時刻は DelegationV1 と同じ RFC 3339 のミリ秒・`Z` にする。mistseed の `verifyWire` でそのまま署名を確かめられる
- **追加の情報は `.tcsig` の外に置く。** 時刻証明・失効文書・署名者の一覧は別ファイルにする。`.tcsig` に署名対象のフィールドは追加しない(§7.5 の検討の結果)
- **検証はネットワークに接続しない。** 接続するのは、署名する側が明示的に時刻証明を取得するとき(`sign --timestamp`、`timestamp`)だけ
- 署名者の一覧と失効は OpenSSH の `ssh-keygen -Y sign / verify`(allowed signers と `-r` の失効ファイル)を手本にする。形式は合わせない(ssh と違う箇所は各節に理由を書く)

#### 判定に使う時刻(判定時刻)

Grant と旧形式の委任の期限(§1)、署名者の一覧の `valid-after` / `valid-before`(§7.3)、失効(§7.2)は、すべてここで定める **判定時刻 t** で判定します。定義はこの 1 か所だけに置き、各節はここを参照します。

| 場合 | 判定時刻 t | 結果 |
|---|---|---|
| A. 時刻証明が確認できた(状態「確認済み」、§7.1) | 時刻証明の時刻 T(TSTInfo の `genTime`) | 下の C・D を除き、そのまま判定に進む |
| B. 確認できなかった(時刻証明なし、または信頼するルート証明書がなく未確認) | `signedAt`(署名者の自己申告) | 自己申告であることを表示する |
| C. 確認済みで、`signedAt` が T + 5 分より後 | ― | 署名を無効(2)にする。時刻証明より後に署名したことになり、矛盾するため |
| D. 確認済みで、`signedAt` が T より前(差の大きさは問わない) | T | 無効にしない。後から時刻証明を付けた署名がこれに当たる。差が 1 時間以上なら注意を表示する |

時刻証明の `accuracy`(誤差)は表示するだけで、判定には使いません(公開 TSA の誤差は通常 1 秒以内で、規則 6 の ±5 分に比べて十分小さいため)。これとは別に、`signedAt` が検証時の現在時刻 + 5 分より後の署名は、場合によらず無効(2)です(§2 の手順 5)。

### 7.1 署名時刻の証明(RFC 3161 タイムスタンプ)

#### 方式の比較と選定

| 観点 | RFC 3161 タイムスタンプ局(TSA) | OpenTimestamps(OTS) |
|---|---|---|
| 無料で使えるか | 無料の公開 TSA がある(FreeTSA など)。ただし可用性の保証はなく、商用 CA の TSA は利用条件が変わることがある | 公開カレンダーサーバーが無料 |
| 証明がすぐ得られるか | 得られる。HTTP 1 往復で署名済みのトークンが返る | 得られない。最初は保留(pending)の証明で、Bitcoin のブロックに入るまで数時間待ち、`upgrade` で取り直す必要がある。保留中の証明はカレンダーサーバーを信頼するだけになる |
| 時刻の精度 | TSA の時計(`accuracy` で明示。通常 1 秒以内) | ブロックの時刻。数時間ずれ得るので、Grant の期限(分単位)の判定には粗すぎる |
| Go での検証に必要な依存 | CMS SignedData と TSTInfo の解析、X.509 の証明書チェーンの検証。`encoding/asn1` と `crypto/x509` だけで書ける | 証明の解析に RIPEMD-160(`golang.org/x/crypto`)が要り、さらに Bitcoin のブロックヘッダが必要 |
| オフラインで検証できるか | できる。トークンに TSA の証明書が入っており、信頼するルート証明書を手元に持てばよい | できない。ブロックヘッダを検証者が Bitcoin ノードかブロックエクスプローラから取得する必要がある |
| ブラウザ(フェーズ 2)で検証できるか | できる。Go の検証コードを WASM にすればそのまま動く | ブロックヘッダの取得にネットワークが必要 |
| 信頼の前提 | TSA と、その証明書を発行した CA を信頼する | Bitcoin のブロックチェーンを信頼する |

**RFC 3161 を採用します。** OTS は、検証者が自分でブロックヘッダを取得する必要があり、証明の確定にも時間がかかるため、「検証は既定でネットワークに接続しない」という前提と合いません。RFC 3161 の欠点は特定の TSA を信頼する必要があることですが、何を信頼するかを検証する人が決められるようにして補います。時刻証明ファイルは DER の先頭バイト(SEQUENCE の `0x30`)で形式を判別できるので、将来ほかの形式を足す余地は残ります。

**依存は追加しません。** 比較した候補は `github.com/digitorus/timestamp`(内部で `github.com/digitorus/pkcs7` を使う)です。使えば実装量は減りますが、PKCS#7 全般を扱うコードを取り込むことになり、使うのはその一部(TSTInfo を包む SignedData の検証)だけです。また、下の検査 1〜4 を省いても動いてしまう汎用の API なので、検査の抜けを依存先の実装に左右されます。標準ライブラリだけで必要な形に絞り、合わない入力はすべて拒否するほうが、攻撃面が小さく、WASM での動作も確かめやすいと判断しました。見込みの実装量は 600〜800 行とテストです。

#### 時刻証明ファイル `.tst`

- 中身は RFC 3161 の TimeStampToken(CMS ContentInfo の DER)そのもの
- 証明の対象(対象ハッシュ)は、**`signature` を含む署名ファイル全体を安定文字列化した UTF-8 の SHA-256**。`.tcsig` は整形した JSON なので、Git の改行変換やエディタの保存で改行やインデントが変わることがある。署名の検証は再文字列化するので書式を問わないが、バイト列を対象にすると時刻証明だけが一致しなくなり、ルート証明書を渡した検証で正しい署名が無効になる。安定文字列化の結果は書式によらず一つに決まるので、これを対象にする(署名ファイルは §2 の検査を通ったものだけを扱うので、文字と数値の表記も一つに決まる)
- 対象ハッシュは `mistsign timestamp --digest 署名ファイル` で 16 進で表示できる(ネットワークに接続しない)。標準の形式なので、`openssl ts -verify -digest <対象ハッシュ> -in 署名.tcsig.tst -token_in -CAfile ルート.pem` でも確認できる(README に手順を書く)
- 既定の名前は `<署名ファイル>.tst`(例: `report.pdf.tcsig.tst`)。最大 64 KiB
- `.tcsig` には時刻証明の有無を書かない(署名後に得るものなので書けない)

#### 取得(署名する側。ネットワークに接続する)

- `mistsign sign --timestamp 入力`: 署名ファイルを作ったあと、書き出す前に TSA に要求する。応答を検証してから、`.tcsig` と `.tst` を両方とも排他的に書き出す。どちらかの出力先が既にあれば、要求する前にエラーにする
- `mistsign timestamp [-o 出力] 署名ファイル`: 既存の署名ファイルに時刻証明を取得する。証明される時刻は取得した時点なので、署名直後に取るよう README で案内する
- TSA の URL は `--tsa URL` か環境変数 `MISTSIGN_TSA` で指定する(`--tsa` を優先)。**既定の URL は組み込まない。** 無料の公開 TSA は可用性の保証がないものが多く、組み込むとその運営者に依存するため。どちらもなければエラーにする。README には設定例として公開 TSA を 2 つ挙げ、可用性の保証がないことを添える
- 要求は `application/timestamp-query` の HTTP POST。**送るのは対象ハッシュ(SHA-256 の値)だけで、ファイルの内容・ファイル名・コメントは送らない**(README に明記)。`certReq = true`、64 bit の乱数 nonce を付ける。応答は 64 KiB まで、タイムアウトは 30 秒、リダイレクトは追わない。トークン自体が署名されているので `http://` の TSA も使える
- 応答の検証: status が granted、nonce が要求と一致、下の検査 1・2・5。信頼するルート証明書(`--tsa-roots` か `MISTSIGN_TSA_ROOTS`)があれば検査 3・4 も行う
- **取得に失敗したときは署名全体を失敗(終了コード 1)にし、何も書き出しません。** 時刻証明を明示的に求めた利用者(特に無人で動くエージェント)が、警告を見落として時刻証明のない署名を配ってしまうのを防ぐためです。エラー文で、時間をおいて再実行するか、`--timestamp` を外して署名し、後で `mistsign timestamp` を使う(証明される時刻は遅くなる)よう案内します

#### 時刻証明の検証

脆弱になりやすい検査 1〜4 を含め、次をすべて満たすときに「確認済みの時刻証明」とします。時刻 T = TSTInfo の `genTime`。

1. **ハッシュの一致**: TSTInfo の messageImprint のハッシュ方式が SHA-256(OID 2.16.840.1.101.3.4.2.1、パラメータは省略か NULL)で、値が対象ハッシュと一致する(定数時間で比較)。さらに signerInfo の署名属性 messageDigest が eContent(TSTInfo の DER)のハッシュと一致し、contentType 属性が id-ct-TSTInfo であること。どちらかが欠ければ拒否
2. **拡張鍵用途**: 署名者の証明書の拡張鍵用途(OID 2.5.29.37)が存在し、critical で、中身が id-kp-timeStamping(1.3.6.1.5.5.7.3.8)の 1 個だけであること。Go の `x509.Certificate.ExtKeyUsage` は critical かどうかを持たないので、`Extensions` の生の拡張を解析して確かめる
3. **信頼するルートまでのチェーン**: 署名者の証明書は signerInfo の sid(issuerAndSerialNumber か subjectKeyIdentifier)で選び、さらに ESS signingCertificate / signingCertificateV2 属性(RFC 2634 / RFC 5816)のハッシュと一致することを確かめる(属性がなければ拒否。証明書のすり替えを防ぐ)。そのうえで `x509.Certificate.Verify` に、Roots = 検証する人が指定したルート証明書だけ、Intermediates = トークン内の証明書、KeyUsages = timeStamping を渡し、チェーンが作れることを確かめる。システムのルート証明書は使わない
4. **発行時刻での有効性**: 3 の `VerifyOptions.CurrentTime` に **T を渡し**、検証時の現在時刻ではなく発行時刻で、チェーンの全証明書の有効期間を判定する(TSA の証明書が期限切れになった後も、期限内に発行されたトークンは検証できる)
5. 署名属性の署名を署名者の証明書で検証できる(下の「対応する方式」以外は拒否)。署名の対象は署名属性の DER で、受け取った `[0] IMPLICIT` の要素の先頭のタグ 1 byte を SET OF(`0x31`)に置き換えたもの(RFC 5652 §5.4)。要素の並べ替えや符号化し直しはしない(受け取ったとおりのバイト列に署名されているため)。ContentInfo は signedData、eContentType は id-ct-TSTInfo、signerInfo はちょうど 1 個、TSTInfo の version は 1、genTime は `Z` 付きの GeneralizedTime
6. T が検証時の現在時刻 + 5 分以下である

`signedAt` と T の関係(T より 5 分を超えて後なら無効)は、判定時刻の定義(§7.0)で扱います。TSA の証明書の失効(CRL / OCSP)はネットワークが必要なので確認しません(README に明記)。

**対応する方式**(これ以外は拒否):

| 項目 | 受け付けるもの |
|---|---|
| messageImprint のハッシュ | SHA-256 |
| signerInfo の digestAlgorithm(署名属性と eContent のハッシュ) | SHA-256 / SHA-384 / SHA-512 |
| 署名方式 | RSA PKCS#1 v1.5(`rsaEncryption` または `sha256/384/512WithRSAEncryption`)、RSA-PSS(MGF1 のハッシュと digestAlgorithm が同じもの)、ECDSA(P-256 / P-384 / P-521、`ecdsa-with-SHA256/384/512`) |
| RSA の鍵長 | 2048 bit 以上 |
| 拒否するもの | SHA-1・MD5、DSA、Ed25519 / Ed448、RSA 2048 bit 未満、署名属性のない signerInfo、複数の signerInfo |

証明書チェーンの署名の検証は `crypto/x509` に任せます(SHA-1 の署名は Go が拒否する)。

#### 信頼するルート証明書

検証する人が信頼する TSA のルート証明書を、`--tsa-roots ファイル` か環境変数 `MISTSIGN_TSA_ROOTS` で渡します。ファイルは PEM で、複数の証明書を含めてよい。どちらも OS のパス区切り(Windows は `;`、それ以外は `:`)で複数のファイルを並べられます。`--tsa-roots` があれば環境変数は使いません。ルート証明書を渡さない検証では日時の偽装が従来どおり通るので、検証する人が環境変数を一度設定すれば、以後は常に確認される状態にできるようにします。

**既定では何も信頼しません(ルート証明書を組み込まない)。** 理由:

- 何を信頼するかは検証する人が決めることで、署名する側や mistsign の配布者が決めるべきではない
- 公開 TSA は証明書を入れ替えることがあり(FreeTSA は 2026 年 3 月に旧証明書が失効)、組み込むとリリースのたびに追従が必要で、特定の運営者に依存する
- 署名する側が `.tst` と一緒にルート証明書を渡しても信頼の根拠にならない(すり替えられる)

#### 時刻証明の状態

検証結果では、時刻証明の状態を次の 3 つに区別し、人向けの表示と `--json`(`time.timestamp.status`)の両方に出します。

| 状態 | `status` | 条件 | 判定時刻(§7.0) | 表示 |
|---|---|---|---|---|
| 時刻証明なし | `none` | `.tst` がない | `signedAt` | 「署名者の自己申告。時刻証明はありません」 |
| 未確認 | `unverified` | `.tst` があるが、信頼するルート証明書が渡されていない | `signedAt` | 「時刻証明はありますが、信頼するルート証明書が指定されていないため確認していません」と、1 行の案内「確認するには --tsa-roots か環境変数 MISTSIGN_TSA_ROOTS にルート証明書の PEM ファイルを指定してください」 |
| 確認済み | `verified` | ルート証明書があり、上の検査 1〜6 をすべて満たす | T | 「時刻証明で確認: T、TSA: <証明書のサブジェクト>」 |

- 未確認のときは、トークンの中身を解析しない(信頼できない入力から得た時刻を表示しないため)。終了コードは変えない
- ルート証明書があり、時刻証明が検査に通らない: 署名は無効(2)。黙って自己申告に戻すと、壊れた・すり替えられた時刻証明を見落とすため
- `--require-timestamp`: 状態が「確認済み」でなければ無効(2)
- `--timestamp-file` で指定しなければ、`<署名ファイル>.tst` があれば読む(ローカルのファイルを読むだけで、ネットワークには接続しない)

これで、Grant の期限後に漏れた leaf 鍵で `signedAt` を偽った署名は、時刻証明を付ければ判定時刻 T が期限後になるので無効になり、付けなければ「自己申告」と表示され、`--require-timestamp` で拒否されます。

### 7.2 失効

#### 失効文書 `tc-sign:revocation`

root の鍵で署名した Mist の署名付き wire です。

```json
{
  "type": "tc-sign:revocation",
  "v": 1,
  "fromId": "did:key:z6Mk…(root)",
  "issuedAt": "2026-12-01T00:00:00.000Z",
  "revoked": [
    { "leaf": "did:key:z6Mk…", "revokedAt": "2026-11-30T12:00:00.000Z", "reason": "任意" }
  ],
  "signature": "<base64url パディングなし>"
}
```

- `fromId` は失効させる許可を出した root。`revoked` は 1〜10000 件。`leaf` は Ed25519 did:key で、重複不可、root と同じ DID は不可。`revokedAt` と `issuedAt` は RFC 3339 のミリ秒・`Z`、`reason` は任意の文字列(最大 1000 文字)
- 失効の単位は「root が leaf に出した許可すべて」。Grant には ID があり、1 個ずつの失効は状態記録で示せる。この文書は状態記録と別に、`.tcsig` を渡す相手へ配れる形として残す。鍵が漏れたら同じ leaf への許可はどれも信用できないので、leaf 単位で足りる
- `revokedAt` は「この時刻以降の署名を信用しない」時刻。漏れた疑いのある時点まで遡って指定できる。未来は不可(`issuedAt` + 5 分まで)
- 最大 1 MiB。数値と文字の検査は署名ファイルと同じ(§2)
- 失効は取り消せない。古い失効文書が渡されても結果が変わらないよう、失効は追加だけにする。新しい失効文書は以前の項目を含めて作る(`key revoke --from`)
- 配布の経路(自分のサイトに置く、署名ファイルと同じ場所に置く、メールで渡すなど)は利用者に任せる。発行・配布・取得・適用の分担は下の「配布・取得・適用」

mistl の `mistl-cap-revoke-v1`(権限の ID を並べ、受信した時点で効く P2P のブロードキャスト)とは別の形式にします。mistsign の署名は後日オフラインで検証されるので、「いつから無効か」を文書に持たせ、ファイルとして渡せる必要があるためです。

#### 作成

`mistsign key revoke --leaf DID [--at 時刻] [--reason 文] [--from 既存の失効文書] [-o 出力] [--password-file F]`

- 自分の鍵(root)で署名する。mistsign の鍵ストアにない root の鍵は受け取らない。MISTL のルート DID の失効文書は、その鍵を持つ mistl が `mistl key revoke` で発行する(0.4.0-beta.2 以降で使える。同じ形式・同じ検査で、デーモンが最新の文書を保持して以前の項目を引き継ぎ、その文書で mistl の旧形式の委任を添付した署名が mistsign・mistl の両方の検証で無効になった)。ルート鍵を書き出して mistsign に渡す方法は、鍵の保管先を増やすので採らない
- `--at` の既定は現在時刻。`--from` を指定すると、その文書(自分が発行したもので、署名が有効なもの)の項目を引き継いで追加する。同じ leaf が既にあれば、早いほうの `revokedAt` を残す
- `-o` 省略時は標準出力。既存の出力先は上書きしない

#### 検証規則

`verify --revocations ファイル`(複数回指定可)で渡します。

1. 各失効文書の形式と署名を検証する。不正なものがあれば検証全体をエラー(1)にする(渡した文書が壊れていることを知らせるため)
2. 署名ファイルに `grant`(または旧形式の `delegation`)があり、その発行者(root)が失効文書の `fromId` と一致し、`fromId`(leaf)が `revoked` に載っているとき、その失効を **適用する**。Grant や委任自体が有効かどうかは問わない
3. 適用する失効が複数あれば、最も早い `revokedAt` を使う
4. 適用する失効があるとき、時刻証明が「確認済み」(判定時刻が §7.0 の場合 A)で、**判定時刻 t < revokedAt** なら有効のまま(失効前に存在した署名)。それ以外(判定時刻が自己申告の `signedAt` である場合 B、または失効時刻以降)は無効(2)。`signedAt` が失効時刻より前でも、時刻証明が確認できなければ無効(`signedAt` は偽れるため)
5. `grant` も `delegation` もない署名や、別の root のものを持つ署名には適用しない(root は自分が出した許可についてだけ権限を持つ)。ただし、その署名の `fromId` が渡された失効文書のどれかの `revoked` に載っていれば、無効にはせず「注意: この鍵は root <DID> から <revokedAt> 以降の失効が申告されています」と表示し、`--json` の `revocationNotices` に出す。`--expect` も一覧も使わない検証者が、漏れた鍵による署名に気づけるようにするため

`grant` を外して署名し直された場合は失効が適用されませんが、上の注意が出ます。また署名は root に帰属しないので、`--expect <root>` や署名者の一覧の `root` 行(§7.3)で確認していれば無効になります。root の鍵自体の失効は扱いません(検証する人が一覧から外す運用とする)。

**位置づけ**: 失効の開始時刻 `revokedAt` は root の自己申告で、過去の日時も指定できます。root が後から失効を出して、自分に不利な署名(時刻証明のない署名)を無効にすることもできます。どの失効文書を適用するかは検証する人が選ぶもので、mistsign が自動で取得・適用することはありません。この点を README に書きます。

#### 配布・取得・適用

失効文書のために新しい配布の仕組み(サーバー、P2P の通知、自動取得)は作らない。失効文書は署名付きのファイルで、誰が運んでも改ざんは検証で分かるため、既存の受け渡しの経路に乗せる。

| 段階 | 担当 | 内容 |
| --- | --- | --- |
| 発行 | Grant を発行した root の鍵を持つもの | mistsign の鍵が root なら `mistsign key revoke`、MISTL のルート DID なら `mistl key revoke`。どちらも追加だけで、新しい文書は以前の項目を含む |
| 配布 | root の持ち主 | 最新の 1 つを、署名ファイルの受け取り手が見られる場所に置く。合意の束(§10)には `bundle --revocations` で収められ、束の検証で適用される |
| 取得 | 検証する人 | 信頼する root の配布先から自分で取得する。mistsign は取得しない(検証はオフライン) |
| 適用 | mistsign | `verify --revocations`(`mistl verify` は mistsign を呼ぶので同じ)。検証ページも同じ文書を受け取る。下の検証規則で、文書の root とGrant の発行者が一致するものだけを適用する |

P2P メッセージの DelegationV1(protocol の `did-delegation.md`、失効リストを持たず期限で切れる)と mistl の `mistl-cap-revoke-v1` には、この文書を使わない。失効文書はファイル署名を後から検証するための任意の追加文書で、期限による失効はそのまま効く。

**ssh との違い**: `ssh-keygen -Y verify -r` の失効ファイルは検証する人のローカルの設定で、署名がなく、載った鍵は時刻に関係なく拒否されます。mistsign の失効文書は root の持ち主が配布するものなので root の署名を付け、時刻証明で失効前と示せる署名は有効のまま残します(過去に正しく出した請求書などを無効にしないため)。

### 7.3 署名者の一覧(allowed signers)

検証する人が「この DID は誰か」を管理するローカルのテキストファイルです。署名はしません(検証する人自身の信頼の設定のため。ssh と同じ)。

```
# 名前 [オプション] DID
山田デザイン事務所 did:key:z6MkAAAA…
"株式会社サンプル 経理" root,valid-after=2026-01-01 did:key:z6MkBBBB…
sample-agent valid-before=2026-12-31T00:00:00Z,types="tc-sign:signature" did:key:z6MkCCCC…
```

- 1 行に 1 件。空行と `#` で始まる行は無視する。UTF-8、最大 1 MiB、10000 行まで
- フィールドは空白区切りで「名前」「オプション(省略可)」「DID」の順。名前に空白を含むときは `"` で囲む(`\"` と `\\` だけをエスケープとして扱う)。名前は 1〜200 文字で制御文字を含まない
- オプションはカンマ区切りで、値に `,` や空白を含むときは `"` で囲む。不明なオプションはエラー(1)
  - `root`: この DID 自身の署名に加えて、この DID が発行した **有効な Grant** を持つ leaf の署名も、この名前として認める(ssh の `cert-authority` に相当)。root の DID を 1 行書けば、許可したエージェントの署名も同じ名前で検証できる
  - `valid-after=時刻` / `valid-before=時刻`: この行を使える期間。`YYYY-MM-DD`(UTC の 0 時)か RFC 3339
  - `types="種類,…"`: この行で認める署名ファイルの `type`(§7.5)。**省略時は `tc-sign:signature` だけを認める**
- 照合: 行は上から順に調べ、最初に合う行を使う
  - `root` なしの行: DID が署名した鍵(`fromId`)と一致
  - `root` ありの行: DID が `fromId` と一致するか、Grant が有効でその発行者と一致する
  - 期間は判定時刻(§7.0)で判定する(`valid-after` ≤ t ≤ `valid-before`)。判定時刻が自己申告の `signedAt` のときは、その旨を表示する
- `verify --signers ファイル` で渡す。合う行があればその名前を表示する。`--name 名前` を併せて指定すると、その名前の行だけを照合に使う(ssh の `-I` に相当)
- 一覧を渡したのに合う行がなければ無効(2)。理由(未登録、期間外、`root` がない行にGrant 付きの署名が合わない、など)を表示する
- `--expect` と同時に指定した場合は両方を満たす必要がある
- 一覧も `--expect` もない検証では、「署名とファイルは一致していますが、署名者が誰かは確認していません(--signers か --expect で確認できます)」と表示し、`--json` で `identity.checked = false` とする

**ssh との違い**:

- 鍵の代わりに DID を書く(Mist の鍵の表し方)
- 名前は 1 行に 1 つで、`user@domain` のパターンやワイルドカードを使わない。日本語の事業者名をそのまま書けるようにするため。複数の名前は複数行で書く
- `cert-authority` の代わりに `root` とする。mistsign は証明書ではなく Grant で許可するため。また ssh の CA 鍵と違い、mistsign の root 鍵は持ち主が自分で署名にも使うので、`root` 行は root 自身の署名も認める
- 時刻の形式は `YYYYMMDD` ではなく RFC 3339(か `YYYY-MM-DD`)で、常に UTC。ssh は既定で検証する端末のローカル時刻で解釈するが、mistsign の他の時刻と揃え、検証する端末によって結果が変わらないようにする
- 期間は検証時の現在時刻ではなく判定時刻(§7.0)で判定する(ssh は既定で現在時刻、`-O verify-time` で指定)。請求書などは数か月後に検証されるので、鍵を入れ替えた後も、期間内に出した署名を検証できるようにするため
- `namespaces` の代わりに `types` とする(§7.5)。また ssh の `namespaces` は省略するとすべての名前空間を認めるが、mistsign の `types` は省略すると `tc-sign:signature` だけを認める。省略時に全用途を認めると、フェーズ 4 で新しい `type`(検収など)を足したときに、既存の一覧がその用途まで認めてしまうため

### 7.4 表示と `--json` の追加

人向けの表示の例(一覧で確認でき、時刻証明がある場合):

```
署名は有効です
署名者: 山田デザイン事務所 (did:key:z6Mk…) ― 署名者の一覧で確認しました
署名日時: 2026-12-01T03:04:05.678Z
時刻証明: 確認済み 2026-12-01T03:04:06Z(TSA: <証明書のサブジェクト>)
```

時刻証明の行は、状態(§7.1)に応じて `時刻証明: なし(署名日時は署名者の自己申告です)` または `時刻証明: 未確認(信頼するルート証明書が指定されていないため確認していません)` と案内の 1 行になります。

`--json` に追加するフィールド(既存のフィールドは変えない):

- `signer.name`: 一覧で合った行の名前(なければ省略)
- `identity`: `{"checked": bool, "by": ["signers"|"expect", ...]}`
- `time`: `{"source": "timestamp"|"self-declared", "at": "<判定時刻>", "timestamp": {"status": "none"|"unverified"|"verified", "genTime"?, "accuracyMs"?, "tsa"?, "digest"}}`(`genTime`・`accuracyMs`・`tsa` は確認済みのときだけ。`digest` は対象ハッシュ)
- `revocation`: 適用した失効があるとき `{"issuer", "revokedAt", "reason"?, "beforeRevocation": bool}`
- `revocationNotices`: 適用はしないが、署名した鍵が失効文書に載っているとき `[{"issuer", "revokedAt", "reason"?}]`
- `grant`: Grant が付いているとき `{"valid": bool, "reason"?, "iss"?, "use"?, "nbf"?, "exp"?}`(発行者・用途・期間。Grant の形が正しくなければ省略)。`reason` は使えない理由のコード
- `delegation.legacy`: 旧形式の委任が付いているとき常に `true`

### 7.5 用途の区別(名前空間)

ssh の署名は名前空間(`-n file` など)を持ち、ある用途の署名を別の用途に流用できないようにしています。mistsign では **署名ファイルに用途のフィールドを足さず、Mist の慣例どおり `type` で用途を区別します。**

- Mist の wire は `type`(`tc-chat:post`、`tc-bot:delivery` など)で種類を分け、`type` も署名対象なので、別の種類の署名には流用できない。mistl も、権限の文書(`t`)に `type` があれば拒否するなど、種類ごとに形を分けている
- 用途ごとに `type` を分ければ、古い mistsign は知らない `type` を「形式が不正」として拒否するので、安全側に倒れる。任意のフィールドを足す方式では、古い検証者はそのフィールドを無視して受理してしまい、v=1 との互換のため必須にもできない
- フェーズ 4 の検収や署名依頼は、意味の異なる行為なので `tc-sign:acceptance` のように別の `type` として定義する。`verify` が受け付ける `type` は既定で `tc-sign:signature` だけとする
- 一覧の `types` オプションで、鍵ごとに認める用途を絞れる(ssh の `namespaces` に相当)。例えば、エージェントの鍵には検収の署名を認めない、と書ける

今回は `tc-sign:signature` 以外の `type` を作らないので、`.tcsig` の形式は変わりません。

### 7.6 ドメインによる確認(設計案。今回は実装しない)

DID の持ち主をドメインで確かめる仕組みの案です。独自の置き場所は作らず、**did:web の DID 文書(`https://<ドメイン>/.well-known/did.json`)に相乗りします。**

- did:web は W3C CCG の DID メソッドで、ドメインの持ち主が静的ファイルを置くだけで運用でき、既存の DID リゾルバや検証ツールと共存できる。mistsign の署名鍵は did:key のまま変えず、did:web の文書を「ドメイン → did:key」の対応表として使う
- 照合: `mistsign verify --domain example.com --online`。`did.json` の `id` が `did:web:example.com` であること、`verificationMethod` に署名者(帰属先か leaf)と同じ Ed25519 公開鍵(`Multikey` / `Ed25519VerificationKey2020` の `publicKeyMultibase`、または `JsonWebKey` の OKP Ed25519)があり、それが `assertionMethod`(署名・主張のための関係)から参照されていること。一致すれば「example.com が公開している鍵」と表示し、しなければ無効(2)。§7.3 の `root` と同じく、委任の root が載っていれば委任された leaf も認める
- 失効文書の置き場所は `service`(種類 `TcSignRevocationList`)で示し、同時に取得して §7.2 の規則で適用する
- ネットワークへの接続は `--online` を付けたときだけ。HTTPS のみ、リダイレクトは同じドメイン内だけ、応答は 64 KiB まで、タイムアウトあり
- 取得した時点の内容を確かめるだけで、過去に載っていたことは証明しない(did:web には履歴がない)。表示で明示する
- A2A の Agent Card(`https://<ドメイン>/.well-known/agent-card.json`)は、エージェントの接続先と能力を説明する文書で、DID のフィールドを持たず、署名は JWS(RFC 8785 の JCS で正規化)と JWK で行う。組織の署名鍵の置き場所としては使わず、フェーズ 3 で「このエージェントの leaf DID」を `capabilities.extensions` の拡張として Agent Card に載せる形を検討する(Agent Card から did:web / did:key を辿れるようにし、逆向きは mistsign 側の文書で示す)

## 8. 今後の予定

- フェーズ 2: LICENSE、CI、ビルド済みバイナリのリリース(mistsign 自身で署名)、インストール不要の検証ページ。設計は §9
- フェーズ 3: `sign --json`、標準入力やファイル以外への署名、人かエージェントかの区別、公開パッケージと MCP サーバー。エージェントの種別や用途の範囲を root が証明する文書を設計するときは、UCAN の Delegation 仕様の権限の表し方(対象、コマンド、ポリシーの組と、委任のたびに範囲を狭めていく考え方)を手本にする。Mist エコシステムには、同じ考え方の mistl の権限の委任(`mistl-cap-v1`: `svc` / `act` / `res`、`prf` による連鎖と範囲の縮小)があるので、形式はこれと揃える方向で検討する
- フェーズ 4: 同じファイルへの追署名(納品者の署名と発注者の検収の署名)、署名依頼のファイル形式(Discord に依存しない)。用途は §7.5 のとおり `type` で区別する

### 共通テストベクタ

Go 実装を基準とする言語非依存の互換テスト用 JSON を [`testdata/vectors/`](../testdata/vectors/README.md) に保存する。時刻と公開テスト鍵を固定し、`just vectors` (または `go run ./tools/vectorgen`) で再生成する。`go test ./...` で生成結果の一致と保存済みケースの再実行を確認する。時刻証明の既存の署名ファイルは、DID が秘密情報検査 (Gitleaks の `generic-api-key`) に当たっていたため従来どおり `timestamptest.FixtureSignature()` に保持するが、共通ベクタにも完全な内容を収録し、他言語から直接読めるようにする。秘密情報の検査がベクタの公開値を誤判定した場合は、guru の例外 (`guru allow add`) で値ごと、またはファイルの現在の内容に限って除外する。

## 9. フェーズ 2(配布と、インストール不要の検証)

検証する側(発注者など、非エンジニアが多い)が何もインストールせずに署名を確かめられるようにし、署名する側がビルドなしで mistsign を入手できるようにします。§1 の互換の前提、既存の `.tcsig` の検証結果、終了コードの意味は変えません。

### 9.1 LICENSE と依存のライセンス

mistsign のライセンスは Mozilla Public License 2.0 とします。tik-choco の他のリポジトリに合わせたもので、特に互換の正本である mistl / mistseed(と mistan)が MPL-2.0 です。MPL-2.0 はファイル単位のコピーレフトで、許容型のライセンスのコードと組み合わせて配布できます。

依存(`go list -deps` で Windows / macOS / Linux のビルドに入るもの)はすべて、出典の表示を条件に再配布を認める許容型のライセンスです。

| モジュール | ライセンス | 入る OS |
|---|---|---|
| `filippo.io/age` | BSD-3-Clause | すべて |
| `filippo.io/hpke` | BSD-3-Clause | すべて |
| `golang.org/x/crypto`、`x/sys`、`x/term` | BSD-3-Clause | すべて |
| `github.com/zalando/go-keyring` | MIT | すべて |
| `github.com/danieljoos/wincred` | MIT | Windows |
| `github.com/godbus/dbus/v5` | BSD-2-Clause | Linux |
| Go の標準ライブラリとランタイム、`wasm_exec.js` | BSD-3-Clause | すべて(検証ページを含む) |

BSD と MIT は、バイナリで配布するときも著作権表示とライセンス文の同梱を求めます。これらをまとめた `THIRD_PARTY_NOTICES` をリポジトリに置き、リリース物と検証ページに同梱します。`go.mod` の依存と `THIRD_PARTY_NOTICES` の記載(モジュールと版)が一致することはテストで確かめます。

### 9.2 CI(GitHub Actions)

- `push` と `pull_request` のたびに、Windows / macOS / Linux で `gofmt -l .` が空であること、`go vet ./...`、`go test ./...`、`go build ./cmd/mistsign` を実行する(`just check` 相当。`just check` にも gofmt の検査 `just fmt-check` を加える)。Go は最新の安定版を使い、Linux では `go.mod` に書いた最小の版でも同じ検査をする
- ファジング(`FuzzVerify`、`FuzzParseSigners`、`FuzzParseRevocation`)は Linux だけで各 30 秒。ファジングの結果は OS に依存しない解析処理なので、3 つの OS で重ねて回すより時間を節約する
- WASM: Linux で `GOOS=js GOARCH=wasm` のテストと、CLI と WASM の結果の比較(§9.4「テスト」)を Node で実行する。検証ページのテストは Playwright で Chromium・Firefox・WebKit の 3 つで実行する(§9.4)。使う道具は `actions/setup-node` と、版を固定した `@playwright/test` だけ
- テストはネットワークに接続しない。モジュールと Go の取得はテストの前の手順で行う
- 使う Action は GitHub 公式のもの(`actions/checkout`、`actions/setup-go`、`actions/setup-node`、`actions/upload-artifact`)だけにし、コミットの SHA で固定する。権限は `contents: read` だけにする。ファジングで失敗した入力は Artifact として保存し、回帰用の入力として取り込めるようにする(`just fuzz` で手元でも同じものを回せる)

### 9.3 検証の中核をファイルパスから切り離す

いまの `VerifyFile(path, sigPath, opts)` は OS のファイルを直接開きます。これを、入力をすべて引数で受け取る関数 `sign.Verify` に分け、CLI と検証ページの両方がこれを呼びます。

```go
// OpenContent は対象ファイルの中身を開きます。署名ファイルの検査が通った後に 1 回だけ呼ばれます。
// recordedName は署名ファイルに記録されたファイル名、actualName は実際のファイル名です
// (表示と、署名時のファイル名との比較に使います)。
type OpenContent func(recordedName string) (r io.ReadCloser, actualName string, err error)

type Input struct {
	Signature []byte        // 署名ファイルの中身(1 MiB まで)
	Content   OpenContent   // 対象ファイル
	ContentName string      // 実際のファイル名が先に分かっているとき(検証ページなど)。署名ファイルが無効でも File.NameMatches に反映する
	Options   VerifyOptions // 時刻証明・ルート証明書・失効文書・署名者の一覧・--expect・現在時刻(既存の型のまま)
	Progress  func(read int64) // 任意。読み込んだバイト数を通知する(検証ページの進み具合の表示用)
}

func Verify(in Input) (Result, error)
```

- 判定はすべて `sign.Verify` の中で行い、`VerifyFile` は「署名ファイルを読む → 対象ファイルを開く関数を作る → `sign.Verify` を呼ぶ」だけの薄い層にする。署名ファイルの読み込み、自動判定(`SignatureTarget`)、通常ファイルの確認(`openRegularFile`)は CLI 側に残る
- 対象ファイルは `io.Reader` として 1 MiB ずつ読みながら SHA-256 を計算し、全体をメモリに載せない。記録されたサイズを超えた時点で読むのをやめ、「サイズが一致しない」とする(巨大なファイルを最後まで読まない)
- 対象ファイルを開くのは、署名ファイルの形式・署名の検査が通った後にする。いまの `VerifyFile` と同じく、署名ファイルが壊れていれば対象ファイルがなくても「無効」(2)になり、エラーの優先順位も変わらない
- ルート証明書はバイト列で受け取る `timestamp.ParseRoots(pems [][]byte)` を追加し、既存の `LoadRoots(paths)` はファイルを読んでこれを呼ぶだけにする
- TSA への要求(`timestamp.Request`、`net/http` を使う)は `internal/timestamp` に残し、`request.go` にビルド制約 `!js` を付ける。WASM のビルドでは代わりに `request_js.go` の `Request`(常にエラーを返す)を使い、`net/http` を含めない。別のパッケージに移すと、既存のテスト `TestRequest` が同じパッケージの関数を修飾なしで呼んでいるため既存のテストを書き換える必要があるので、移さない。`request_js.go` の `client` 引数は `any` にして `net/http` の型に依存させず、既存のテストを変えずにビルドできるようにした。`mistsign.wasm` は 8,639,874 バイトから 8,256,959 バイト(gzip で 2,341,827 バイトから 2,241,220 バイト)に小さくなった
- 既存のテストは変更せずに通す。`sign.Verify` 自体のテストは、メモリ上のバイト列だけで行うものを追加する

### 9.4 インストール不要の検証ページ

想定する利用者は、納品物や請求書と `.tcsig` を受け取った非エンジニアです。受け取る側は iPhone や Mac の Safari が多いと想定します。ファイルをドラッグするか選ぶと、ブラウザの中だけで検証します。

#### 方式: 標準の Go で WASM にする

検証コードは §9.3 の `sign.Verify` を `GOOS=js GOARCH=wasm` でビルドして使い、JavaScript では検証も比較も書かない。JavaScript の役割は、ファイルの受け取り、Go への受け渡し、Go が返した文言の表示だけにする(DID の照合、総合結果の決定、文言の組み立ても Go で行う)。

標準の Go と TinyGo を、検証に使う処理(時刻証明の検証・安定文字列化・Ed25519・SHA-256)を同じように呼ぶ試作で比べた結果です(2026-11-30、Go 1.27.4、TinyGo 0.44.0 + binaryen 133、Node 22 で実行)。

| | 標準の Go | TinyGo |
|---|---|---|
| WASM の大きさ(そのまま / gzip / brotli) | 7.6 MB / 2.1 MB / 1.6 MB | 2.6 MB / 1.0 MB / 0.7 MB |
| 実在の TSA 4 社のトークン(`crypto/x509`・`encoding/asn1`) | 4 社とも確認済み、Apple の SHA-1 は拒否(CLI と同じ) | 同じ |
| `encoding/json` と安定文字列化、Ed25519 | 動く | 動く |
| SHA-256(256 MiB) | 1.27 秒 | 0.77 秒 |
| 既存のテスト(`GOOS=js` でのテストの実行) | 実行できる。ファイルパスに依存するテストだけ Windows の Node で失敗(§9.3 で CLI 側に残る部分) | `os.SameFile` がなくビルドできない |
| 必要な道具 | Go だけ(CLI と同じ) | TinyGo と binaryen を追加で固定する必要がある |

標準の Go を選びます。

- CLI と同じコンパイラ・ランタイム・標準ライブラリで動くので、判定の食い違いが起きる余地がいちばん小さい。TinyGo はランタイム(`reflect`、マップ、GC)を独自に実装していて、標準ライブラリの対応にも欠けがあり、今回は動いても今後の Go の更新で差が出るおそれがある。署名の検証では、大きさより判定の一致を優先する
- 既存のテストをそのまま `GOOS=js GOARCH=wasm` で実行でき、CI に別の道具を足さずに済む
- 大きさは、実際のページの `mistsign.wasm` で 8.6 MB(gzip で 2.4 MB)。初回だけの読み込みで、以後はブラウザのキャッシュが効く。速さは、数百 MB のファイルでも数秒の差にとどまる

#### 構成

| ファイル | 内容 |
|---|---|
| `cmd/mistsign-wasm/main.go` | `GOOS=js` のときだけビルドする入口。`tcSignVerify(要求)` を JavaScript に公開し、`sign.Verify` を呼んで、結果の JSON と表示文言を返す |
| `internal/sign/explain.go` | 検証ページの総合結果と表示文言を `Result` から組み立てる(Go のテストで文言を確かめられるようにするため。CLI の表示は変えない) |
| `web/index.html`、`web/app.js`、`web/worker.js`、`web/style.css` | 検証ページ。外部のスクリプト、フォント、画像、解析ツールは読み込まない |
| `web/e2e/` | Playwright のテスト(§9.4「テスト」) |
| `.github/workflows/pages.yml` | main への push で、検証ページをビルドして GitHub Pages(`https://tik-choco.github.io/tc-sign/`)に公開する。公開物の SHA-256 の一覧(`web-SHA256SUMS`)を成果物にも残す。権限は、ビルドが `contents: read`、公開が `pages: write` と `id-token: write` だけ |

`just web` で `web/dist/` に、ページ一式・`mistsign.wasm`・ビルドに使った Go の `wasm_exec.js`・`LICENSE`・`THIRD_PARTY_NOTICES` をまとめる(`web/dist/` はコミットしない)。

#### 読み込みと Worker

1. ページが `mistsign.wasm` を取得して `WebAssembly.compileStreaming` でコンパイルする。あわせて `wasm_exec.js` と `worker.js` の本文を取得する(取得はすべて同じサイトから。読み込みが終わった後は通信しない)
2. 2 つの本文をつないだ `Blob` から `blob:` の URL を作り、Worker を起動する。Worker には、コンパイル済みの `WebAssembly.Module` を `postMessage` で渡す。Worker は渡された Module を実体化するだけで、**通信を一切必要としない**
3. 検証のたびに、ページは選ばれた `File` を Worker に渡す(`File` はコピーされず、参照だけが渡る)。Worker は `FileReaderSync` で 4 MiB ずつ読んで Go に渡し、ファイル全体をメモリに載せない。進み具合をページに送り、ページには進捗と「中止」ボタンを出す(中止は Worker を止めて作り直す)

- Worker を同じサイトの URL から起動すると、その Worker には HTTP ヘッダーの CSP しか適用されず、ページの `<meta>` の CSP が効かない。GitHub Pages ではヘッダーを設定できないので、`blob:` の URL から起動して、ページの CSP を引き継がせる。引き継ぎの扱いはブラウザごとに確かめる必要があるので、Chromium・Firefox・WebKit の 3 つで自動テストする(下記)
- Worker に URL ではなくコンパイル済みの Module を渡すので、Worker の中では `fetch` も `importScripts` も使わない

#### 外部に送信しない仕組み

CSP は `default-src 'none'` から始め、必要なものだけを許可する。GitHub Pages では HTTP ヘッダーを設定できないので `<meta http-equiv="Content-Security-Policy">` で指定する。公開先は `https://tik-choco.github.io/tc-sign/` で、tik-choco の他のアプリ(`/tc-note/` など)と**同じオリジン**になるため、読み込みと通信の許可は `'self'`(オリジン全体)ではなく、検証ページのパスだけに絞る。パスはビルド時に埋め込む(`go run ./web/build -base <URL>`。既定は `https://tik-choco.github.io/tc-sign/`。手元のテストでは `http://127.0.0.1:<port>/tc-sign/`)。公開するページの CSP の全文:

```
default-src 'none'; script-src https://tik-choco.github.io/tc-sign/ 'wasm-unsafe-eval'; style-src https://tik-choco.github.io/tc-sign/; connect-src https://tik-choco.github.io/tc-sign/; worker-src blob:; base-uri 'none'; form-action 'none'
```

| 指示 | 理由 |
|---|---|
| `default-src 'none'` | 指示を書かなかった種類(画像・フォント・フレーム・メディア・manifest など)はすべて禁止する。画像・フォント・フレームは使わない(印は文字と CSS で描く) |
| `script-src https://tik-choco.github.io/tc-sign/` | 検証ページ自身の `app.js` を読み込むため。同じオリジンの他のアプリのスクリプトは読み込めない。インラインのスクリプトと `eval` は許可しない |
| `script-src 'wasm-unsafe-eval'` | WebAssembly のコンパイルと実体化に必要。JavaScript の `eval` は許可しない |
| `style-src https://tik-choco.github.io/tc-sign/` | 検証ページ自身の `style.css` のため。インラインの style は使わない |
| `connect-src https://tik-choco.github.io/tc-sign/` | ページが `mistsign.wasm`・`wasm_exec.js`・`worker.js` を取得するためだけに必要。外部のサイトへの通信に加えて、**同じオリジンの別のパス(他のアプリ)への通信も止まる** |
| `worker-src blob:` | `blob:` の URL から Worker を起動するため(ページの CSP を Worker に引き継がせる方法。上記) |
| `base-uri 'none'` | `<base>` で相対 URL の向き先を変えられないようにする |
| `form-action 'none'` | フォームの送信先を禁止する(ページにフォームは置かない) |

- パスで絞った許可は、ブラウザがリダイレクトを追った後はパスを見なくなる(CSP の仕様)。`/tc-sign/` の下から同じオリジンの別のパスへリダイレクトする要求があれば、その先へは届いてしまう。GitHub Pages が `/tc-sign/` の下で行うリダイレクトは、末尾の `/` を補うもの(同じパスの下)だけなので、許容する
- ページ内に外部へのリンクとフォームを置かない。説明に必要な URL(リポジトリなど)は、リンクにせず文字として表示する。`<meta name="referrer" content="no-referrer">` も付ける
- 表示はすべて `textContent` で行い、`innerHTML` は使わない(ファイル名やコメントなど、受け取った文字列を HTML として解釈しない)
- `connect-src` を `'none'` にする案(WASM を base64 にしてスクリプトとして読み込む)は採らない。gzip での大きさが約 35% 増え(試作で 2.1 MB → 2.85 MB)、許可が残るのは検証ページ自身のパスだけなので、許可しても信頼する相手は増えないため
- 「外部に送信しません」と言い切るのは、下の自動テストで遮断(外部のサイトと、同じオリジンの別のパスの両方)を確かめたブラウザ(Chromium 系の Chrome・Edge、Firefox、Safari を含む WebKit)だけにする。ページには次のように表示する

  > このページは、選んだファイルをどこにも送信しません。検証はこのブラウザの中だけで行います。ページ自身のファイル(tik-choco.github.io/tc-sign/ の下)を読み込む以外の通信は、Content-Security-Policy で禁止しています(同じサイトの別のページへの送信も含みます。Chrome・Edge・Firefox・Safari で自動テストにより確かめています)。ページの読み込みが終わった後は、インターネットの接続を切っても検証できます。

  README にも、読み込み後は通信を切っても検証できることを書く
- 配信中のページが、リポジトリのコードからビルドしたものと同じかを確かめられるよう、ビルドのたびに公開物の SHA-256 の一覧(`web-SHA256SUMS`)を作り、公開物と GitHub Actions の成果物に置く。リリースにも同じ一覧を載せる(§9.5)

#### 同じオリジンを共有することの危険と緩和策

`tik-choco.github.io` の下のアプリはすべて同じオリジンなので、ブラウザから見ると同じサイトです。他のアプリに問題(改ざんや脆弱性)があったときに、検証ページが影響を受けないよう、次のようにします。

- **共有される保存領域を使わない:** `localStorage`・`sessionStorage`・`IndexedDB`・Cookie・Service Worker・Cache Storage は同じオリジンの他のアプリと共有されるので、検証ページは使わない。ページのコードにこれらの API が現れないことを Go のテストで、検証の後にどれも空であることを Playwright で、3 つのブラウザで確かめる。他のアプリが登録した Service Worker が検証ページの要求を横取りする危険は、Service Worker の登録範囲がそのアプリのパスに限られる(既定ではスクリプトのあるパスの下)ので、通常は及ばない
- **読み込みと通信をパスで絞る:** 上の CSP のとおり。同じオリジンの別のパスへの通信が止まることを自動テストで確かめる
- **残る危険(対策は実装しない):** 同じオリジンの他のアプリのページは、検証ページを別のウィンドウ(`window.open`)や枠(`<iframe>`)で開き、同じオリジンなので、その中身(表示している結果や、選ばれたファイルの内容を扱う JavaScript の状態)を読み書きできる。枠の中に表示されることを禁じる `frame-ancestors` は `<meta>` の CSP では指定できず、GitHub Pages では HTTP ヘッダーも付けられないので、この危険は防げない。利用者が、他のアプリから開かれた検証ページではなく、URL を直接開いて使う限りは影響しない
- **解消する方法:** 検証ページを専用のオリジン(例えば専用のサブドメインの独自ドメインや、専用の GitHub の組織のページ)に移せば、他のアプリとオリジンが分かれ、保存領域の共有とウィンドウ・枠からの操作の危険はどちらもなくなる。HTTP ヘッダーを付けられる配信先なら、`frame-ancestors 'none'` と、ほかのウィンドウとの関係を切る `Cross-Origin-Opener-Policy: same-origin` も指定できる

#### 入力と照合

- **ファイルの受け取り:** ドラッグに加えて「ファイルを選ぶ」ボタンを置く(スマートフォンではこちらを使う)。対象ファイルと `.tcsig` は、まとめて選んでも 1 つずつ選んでもよい。選んだファイルは一覧に表示し、1 つずつ取り除ける。拡張子で振り分ける(`.tcsig`、`.tst`、`.pem` / `.crt` / `.cer`。`type` が `tc-sign:revocation` の JSON は失効文書)。それ以外が 1 つなら対象ファイルとする。対象ファイルの候補が 2 つ以上あるときは、`.tcsig` に記録されたファイル名と同じものを使い、なければ選び直しを求める。署名者の一覧は「詳しい設定」の欄で別に選ぶ
- **相手から知らされた DID の照合欄:** 「相手から知らされた DID」を貼り付ける欄を置く。値は Go 側で前後の空白と改行を取り除き、CLI の `--expect` と同じ規則・同じ検証コード(`VerifyOptions.Expect`)で照合する(有効な Grant の発行者、または署名した鍵の leaf と一致すればよい)。JavaScript では比較しない
  - 一致 → 総合結果は「確認済み」。不一致 → 「無効」
  - 欄が空で、署名者の一覧もない → 「署名者が未確認」
- 任意で、時刻証明(`.tst`)、ルート証明書(複数可)、失効文書(複数可)、署名者の一覧と名前、「時刻証明を必須にする」(`--require-timestamp`)を「詳しい設定」で渡せる。Grant の発行者の状態記録と、旧形式の委任を読む設定は、検証ページにはまだない(CLI だけ)
- **現在時刻:** ブラウザの時計(`Date.now()`)を `Options.Now` として渡す
- **日時の表示:** 端末の時間帯で、日時ごとにその時点の時差を使って表示し、「2026年11月30日 9:00(UTC+09:00、Asia/Tokyo)」の形で時差と時間帯の名前を併記する。UTC の時刻も並べて表示し、CLI の `signedAt` と同じ時刻であることを確かめられるようにする。時差は入力として渡す(Worker が端末の時間帯で日時ごとの時差を求める関数 `offsetAt` と、`Intl` の時間帯の名前を Go に渡す)ので、テストでは同じ時差の表を Node とネイティブに渡して結果の一致を確かめる。夏時間をまたぐ日時(`America/New_York` など)はテストで確かめる
- 結果の JSON(CLI の `--json` と同じ形)も、ページから保存できるようにする(`Blob` と `download` 属性による保存で、通信はしない)
- **狭い画面:** DID や長いファイル名は折り返して(`overflow-wrap: anywhere`)、横にはみ出さないようにする。ボタンは指で押せる大きさにする
- **見た目と操作:** 色・余白・角丸・影は tik-choco の他のアプリ(tc-chat、tc-web-p2p など)と同じトークンを使う。ただし、広い面にぼかし付きの影を付けると WebKit の再描画が重くなり、検証中の画面が止まるので、影は小さな要素だけに使い、パネルや結果は枠線で区切る。同じ理由で、進捗は状態の文と同じ場所に重ねて表示し、検証を始めても下の内容がずれないようにする。表示の色は OS の設定に合わせ、ヘッダーのボタンで「OS に合わせる・明るい・暗い」を切り替えられる。他のアプリと違い、選んだ色は保存しない(共有の保存領域を使わないため。ページを開き直すと OS の設定に戻る)。選んだファイルの一覧の下に、足りないもの(署名ファイル・対象ファイル)を案内する。検証ボタンは画面の下にあるので、結果が出たら総合結果まで画面を戻し、フォーカスも移す。ドロップ領域では Enter / Space でファイルの選択を開ける

**DID を URL の `#` 以降に入れて渡す案(実装しない):** `…/#expect=did:key:z6Mk…` のようなリンクで照合欄に DID を入れておけば、受け取った人は貼り付けずに済みます。しかし、改ざんしたファイルに自分の鍵で署名し直した人が、自分の DID を入れたリンクを送れば、ページは「確認済み」と表示してしまいます。照合の意味は「署名とは別の経路で知らされた DID と一致すること」なので、署名と同じ経路(同じメールなど)で届くリンクに DID を入れると、照合の意味がなくなります。実装するなら、リンクから入れた値は「確認済み」にはせず、「リンクで指定された DID と一致(リンクの送り主が指定した値です)」という別の表示にとどめ、総合結果は「署名者が未確認」のままにする必要があります。今回は実装しません。

#### 総合結果と表示文言

ページのいちばん上に総合結果を 1 つだけ出す。色だけで区別せず、印と最初の文でも区別する。チェックの印と緑色は「確認済み」だけに使う。

| 総合結果 | 条件 | 印・色 | 最初に表示する文 |
|---|---|---|---|
| 確認済み | 署名が有効で、署名者を照合欄の DID か署名者の一覧で確認できた | ✔ 緑 | ✔ 確認済み: 署名は正しく、署名者は〈名前、または「あなたが入力した DID の持ち主」〉です |
| 署名者が未確認 | 署名は有効だが、照合欄が空で署名者の一覧もない | ⚠ 黄(注意) | ⚠ 署名者が未確認: このファイルに署名を付けた人が誰かは、まだ分かりません。誰でも自分の鍵で署名を作れます |
| 無効 | 署名・ファイル・照合・一覧・失効・時刻証明のいずれかが合わない(CLI の終了コード 2) | ✖ 赤 | ✖ 無効: この署名は確認できませんでした |
| 確認を始められなかった | 入力の誤り(CLI の終了コード 1) | ? 灰色 | ? 確認を始められませんでした |

「署名者が未確認」のときは、最初の文の後に次を続ける: 「ファイルは、署名が付けられたときから変更されていません。署名した人を確かめるには、相手から(メールや契約書など、このファイルとは別の方法で)知らされた DID を、下の『相手から知らされた DID』の欄に貼り付けてください。」

**総合結果の下に出す詳細**(それぞれ最初の文):

| 項目 | 状態 | 最初に表示する文 |
|---|---|---|
| 署名した鍵 | 本人の鍵(Grant なし) | 署名した鍵: 署名者本人の鍵です |
| 署名した鍵 | 許可された別の鍵(Grant が有効) | 署名した鍵: 署名者本人(DID …)が、自分の代わりにファイルへ署名することを認めた別の鍵です(自動処理用の鍵など)。認めた期間: 〜 から 〜 まで。署名者としては本人として扱います |
| 署名した鍵 | Grant が使えない、または旧形式の委任(総合結果は無効) | ⚠ 本人が別の鍵に署名を任せたと書かれていますが、ファイル署名を認めたものとは確認できませんでした。本人の署名としては扱いません(署名した鍵: DID …) |
| 時刻 | 時刻証明なし | 署名日時: 2026年11月30日 9:00(UTC+09:00、Asia/Tokyo)。これは署名した人が自分で記録した日時で、第三者による証明はありません |
| 時刻 | 時刻証明が未確認(ルート証明書なし) | 時刻証明が付いていますが、まだ確認していません(この確認は任意です)。それまでは、署名日時は署名した人が自分で記録したものとして扱います。確認したい場合は、時刻証明の発行元(TSA)のルート証明書を、署名した人から受け取るのではなく、発行元の公式サイトなど別の経路で入手して「詳しい設定」で追加してください |
| 時刻 | 時刻証明が確認済み | 時刻証明: 確認済み。このファイルの署名が遅くとも 2026年11月30日 9:00(UTC+09:00、Asia/Tokyo)には存在していたことを、時刻証明の発行元「○○」が証明しています |
| 時刻 | 時刻証明の検証に失敗(ルート証明書を指定したが検証できない。総合結果は無効) | 時刻証明: 確認できませんでした(指定されたルート証明書では検証できませんでした) |
| 失効 | 失効文書が適用され、時刻証明で失効前と確認できた | 失効: この鍵は 〜 に、本人(root)によって使用停止(失効)にされています。この署名は、時刻証明により失効より前に作られたと確認できたため有効です |
| 失効 | 失効後、または失効前と確認できない | (総合結果は無効)✖ この鍵は 〜 に、本人(root)によって使用停止(失効)にされています。この署名が失効より前に作られたことを確認できません |
| 失効 | Grant なしで署名した鍵に、ほかの root からの失効の申告がある | ⚠ この鍵は、root 〜 から 〜 以降の使用停止(失効)が申告されています |

ファイル名の違い、そのほかの注意(CLI の `notices`)は「注意」として続けて表示する。無効のときは、理由(CLI の `errors`)を箇条書きで表示する。文言の全文と組み合わせは `internal/sign/explain.go` のテストで固定する。

#### テスト

- **CLI と WASM の一致:**
  - CI の Linux で `GOOS=js GOARCH=wasm go test ./internal/stablejson ./internal/timestamp ./internal/sign` を Node で実行する(実在の TSA 4 社のトークンと互換ベクタのテストを含む。`httptest` のサーバーを使う `TestRequest` のように WASM では動かないものだけ除外し、除外したものを CI の設定に明記する)
  - `cmd/mistsign-wasm` に、検証の場合分け(有効、改ざん、Grant あり・無効、時刻証明の 3 つの状態と判定時刻の 4 つの場合、失効の前後、一覧あり・なし、照合欄の一致・不一致・前後の空白、未来の `signedAt` など)の入力を作り、(a) ネイティブの `sign.Verify` と `explain` と (b) Node で読み込んだ `mistsign.wasm` の `tcSignVerify` に同じ入力を渡して、結果の JSON・総合結果・文言が一致することを比べるテストを置く。(b) は検証ページと同じ入口と、同じ「4 MiB ずつ読む」受け渡しを通す。Node がなければ省略し、CI では省略を失敗として扱う
- **ブラウザ(Playwright。Chromium・Firefox・WebKit の 3 つ):** CI に `@playwright/test` を足す(版は固定し、`package-lock.json` をコミットする。CI の Linux ジョブでブラウザを取得してから実行する)。テストはネットワークに接続しない(ページは手元の静的サーバーから配信し、それ以外への要求は Playwright の `route` ですべて止めて記録する)
  - **遮断:** Worker の中から外部のサイトへ `fetch`・`XMLHttpRequest`・WebSocket で接続しようとして失敗し、CSP の違反として扱われること(外部への要求が 1 件もブラウザの外に出ないこと)を、3 つのブラウザでそれぞれ確かめる。ページ側からの外部への接続も同様に確かめる
  - 検証の流れ: 有効(照合欄で確認済み)、署名者が未確認、無効(改ざん、照合欄の不一致)、確認を始められない、を 3 つのブラウザで
  - 読み込み後に通信を切って(`context.setOffline(true)`)検証できること
  - WebKit でスマートフォンの画面サイズ(iPhone の端末設定)の表示: 長い DID とファイル名で横にはみ出さないこと、ファイルを選ぶボタンで選べること
  - 大きなファイル: 数百 MB のファイルで、検証中もページが応答すること(`requestAnimationFrame` の間隔で確かめる)と所要時間を測る。時間がかかるので、CI では小さめの大きさで回し、数百 MB は手元で実行して報告する
- 3 つのうち遮断を確かめられないブラウザがあれば、そのブラウザでは検証を実行せず理由を表示する案を第一候補として、利用者に確かめる
- 実機の iPhone での確認は、できなければ未確認として報告する

#### 公開

GitHub Pages の `https://tik-choco.github.io/tc-sign/` で公開する(tik-choco の他のアプリと同じ形。独自ドメインは使わない)。公開元は GitHub Actions(`.github/workflows/pages.yml`)で、`web/dist` はコミットしない。

### 9.5 ビルド済みバイナリのリリース(概要)

詳細な手順は `docs/RELEASE.md` に書き、鍵を使う設定の前に利用者に確かめます。

- タグ `v*` の push で、Windows / macOS / Linux の amd64 と arm64 のバイナリを `CGO_ENABLED=0`、`-trimpath` でビルドし、`LICENSE`・`THIRD_PARTY_NOTICES`・README と一緒にまとめて、`SHA256SUMS` とともに GitHub Releases に載せる
- リリース物には mistsign 自身の署名(`.tcsig`)と時刻証明(`.tst`)を付ける。CI に置くのは、プロジェクトの root 鍵から期限付きの Grant を渡した leaf 鍵だけにし、root 鍵は利用者の手元で保管する。利用者は README に載せた root の DID で検証する

## 10. 合意(`mistsign:agreement` v1)の Go 実装

TypeScript 版 mistsign の `docs/AGREEMENT.md`(Draft 0.2)の提案・意思表示・証拠束・検証・合成を、`internal/agreement` に独立して実装する。仕様・TS 参照実装・共通ベクタの取り込み元は `internal/agreement/testdata/SOURCE.md` に記す(リポジトリ tik-choco-lab/mistsign、コミット `23c76185be93208344dcfd87c652d8ac2631baa0`、`test/agreement/agreement.json` の SHA-256 `20aecee9…baa40`)。既存の `.tcsig`・DelegationV1・`tc-sign:revocation` の形式・意味・受理規則は変えず、既存の解析器(`internal/jsoninput`)にも手を入れない。

### 10.1 構成

| ファイル | 内容 |
|---|---|
| `strict.go` | 生バイトからの厳格な入力検査(§2.1)。UTF-8・BOM・孤立サロゲート(文字・エスケープの双方)・デコード後の重複キー(全階層)・整数だけの数値(`^(?:0\|-?[1-9][0-9]*)$` かつ ±(2^53−1))・深さ 128・サイズ上限(§2.2)を、文字列のデコード後に左から 1 回の走査で検査する。`.tcsig` 用の検査とは別の専用トークナイザ |
| `schema.go` | 共通型(DID・Digest・ContentId・Signature・Base64・Timestamp・Label・MediaType)、フィールドの許可集合、拡張(§3.5) |
| `parse_proposal.go` | `ParseProposal`。提案の検査と合意 ID(C(提案) の SHA-256)。検査の順序は TS 参照実装に合わせ、複数の誤りがあるときの返却コードも一致させる |
| `proposal.go` | 署名依頼の提案の作成(`Request` / `Encode` / `ID`)。`Encode` は書き出す前に `ParseProposal` を通す |
| `decision.go` | `ParseDecision`、`SignDecision` / `SignDecisionWith`(署名直前に提案・期限・Grant・状態記録を確かめ、署名を fromId の鍵で自己検証する) |
| `bundle.go` | 束の検査(構造・参照・件数・署名)、`CreateBundle`、`MergeBundles`(決定・時刻証明・失効・状態記録・対象・proof を識別子で重複排除し、識別子順に整列する) |
| `verify.go` | `Verify` / `VerifyDecision`(§6.5 の擬似コード、§6.2〜§6.4)。ポリシー `Options` は束の外から渡す |
| `result.go` | 機械可読な結果(§6.6)。`Result` の JSON は TS 参照実装の出力と同じキー・形 |
| `errors.go` | 仕様のエラーコードを持つ `*Error`(`Code`・`Status`(invalid か error)・`DecisionID`) |

内部の検査は TS 参照実装と同じ順序で行い、失敗は panic で巻き戻して公開関数の境界(`recover`)で `*Error` に戻す。外へ panic は漏らさない。

### 10.2 既存コードの再利用

- 正規化 C(x): `internal/stablejson`(仕様のプロファイルと同一)。
- 署名対象: 意思表示は「トップレベルの `signature` だけを除く全項目」で、`sign.SigningPayload` と同じ規則。テストは `sign.SigningPayload` の結果と署名対象の一致を確かめる。
- Grant: `grant.Verify` に用途 `agreement`・合意 ID・状態記録を渡す。**使えない Grant は leaf へ格下げせず、その票を算入しない**(`invalid-grant`、理由は `grant.reason`)。旧形式の委任が付いた票は、期間や署名が正しくても `legacy-delegation` で算入しない。読むための設定も置かない。
- 失効: `sign.ParseRevocation`(`internal/sign/export.go` で `parseRevocation` を公開)。束に収めた失効文書は、厳格に読んだ値を正規化したバイト列にして同じ検証器に通す(TS 版と同じ)。ローカルの失効文書は従来の `.tcsig` 系の検査で読む。
- 署名者の一覧: `sign.ParseAllowedSigners`(同じく公開)。照合は合意用に別実装する(§6.4: types を省略した行は `tc-sign:signature` のみなので、`mistsign:agreement-decision` を明示した行だけが合う。Grant の票は leaf を空にして照合し、leaf だけの行が root の本人性を証明しないようにする)。結果のコードは `signer-root-required` / `signer-type-mismatch` / `signer-outside-period` / `signer-unlisted`。
- 時刻証明: `timestamp.Verify`(§7.1 の受理方式)。複数トークンは全て検証して確認済みのうち最も早い genTime(同時刻は DER の SHA-256 の小さいもの)を採用する。ルートが渡されているのに検証能力がない(`Options.NoTimestampVerifier`)、または確認済みの時刻証明が必須(`timePolicy` / `RequireTimestamp`)なのに検証器がないときは `timestamp-unsupported`(error)。

### Grant と状態記録の載せ方

合意は長く残る証拠なので、検証に使う状態記録も束に入れて渡せるようにする。

- 意思表示に `grant`(GrantV1)と `stateDigest`(署名時に確かめた状態記録の digest、16 進 64 桁)を足す。どちらも署名対象に含む。片方だけのもの、`delegation` と同時に付いたものは `invalid-format`
- 証拠束に任意の配列 `states`(StateV1、最大 256 件、digest 順)を足す。空なら書き出さない。当事者以外の記録は `attachment-target-mismatch`、形式や署名が正しくないものは `invalid-state`
- 検証には `stateDigest` と一致する記録が必要。束の `states` か、検証者が渡す `--state` のどちらにあってもよい。両方を合わせて失効や食い違いを調べるので、束を作った人が後の失効を省いても、検証者が新しい記録を渡せば見つけられる。渡された記録は間引かない(protocol は最新と直前 16 件だけを保存するが、ここでは古い合意の時点の記録が要る)
- 署名(`mistsign accept --state`)でも、Grant と状態記録で認められるかを確かめてから書き出す
- 追加した除外コードは `invalid-grant`・`legacy-delegation`・`signer-stopped`(直接署名した当事者の鍵が、本人の状態記録で止められている)

### 10.3 公開 API(CLI から使う想定)

- `ParseProposal(raw) (*Proposal, error)` — `Proposal.ID`(合意 ID)、`Proposal.Canonical`(C(提案))、型付きのフィールド。
- `SignDecision(proposal, key, party, decision, signedAt, comment, grant, state) (document, decisionID, error)` — 整形した JSON(キー順・2 スペース・末尾 LF)と decisionId を返す。`party` が空なら Grant の発行者、なければ署名者自身。外部の署名器は `SignDecisionWith(proposal, Signer, decision, DecisionOptions)`。
- `ParseDecision(raw)` / `DecisionID(raw)`。
- `CreateBundle(proposal, decisions, Attachments) (*Bundle, error)`、`MergeBundles(inputs) (*Bundle, error)`、`(*Bundle).Encode()`。
- `Verify(bundle, Options) *Result`(`--json` は `json.Marshal(result)`)、`VerifyDecision(proposal, decision, Options, Attachments) (*DecisionResult, error)`。
- `Options`: `Now`・`ExpectedAgreementID`・`PreviousProposals`・`ExpectedParties`・`AllowedPurposes`・`RequireTimestamp`・`TSARoots`(PEM または DER)・`Signers`・`Revocations`・`States`・`Verifier`・`DirectOnly`・`RequireContent`・`Contents`(`ContentBytes` / `ContentFile`。ストリームで読み、全体を保持しない)。nil は「指定なし」、空でも nil でなければ「指定あり」。

### 10.4 共通ベクタの再生

`internal/agreement/testdata/agreement.json`(194 ケース: proposal 45・decision 22・verify 123・merge 4)を取り込み(`.gitattributes` の `-text` で改行変換も止める)。時刻証明トークンの SHA-256 である期待値 `tokenDigest` の 12 行は、機密情報の自動検査に検出されるためファイルから外し、テストで採用されるべきトークンから計算し直す(詳細は `testdata/SOURCE.md`)。`TestVectorFileIsPinned` は、外した行を戻したバイト列が取り込み元の SHA-256 と一致することを確かめる、`vectors_test.go` が全ケースを再生する。比較は TS 側のハーネス(`src/agreement/vectors.test.ts`)と同じで、次のとおり。

- proposal / decision(署名)/ merge: 正規化バイト列・payload・署名文書・各 ID を完全一致で比べる。不正が期待されるケースはエラーコードが一致すること。
- verify: 結果の JSON を期待値の部分一致(Jest の `toMatchObject` と同じ。配列は長さも一致)で比べる。`all-formed` だけは結果全体の完全一致。status が `formed` / `pending` / `rejected` / `expired` なら `errors` は空。時刻証明のケースは `decisions[].time`(`rejectedTokens` を持つもの)を部分一致でなく完全一致で比べる。
- この Go 実装は取り込み元の TS 実装から独立しており、ベクタの期待値は Go 側から再生成しない。Go 側の `testdata/vectors/`(`internal/vectors` が生成する 8 カテゴリ)とは混ぜない。
- ファイル署名も TS 版のベクタ `internal/sign/testdata/file-sign.json` で比べる(`internal/sign/file_sign_vectors_test.go`)。理由などのコードは、この実装の日本語の文言に対応づけて照合する。
- Grant を使う合意は `testdata/vectors/agreement-grant.json`(31 ケース)で確かめる。
- スキップ(`t.Skip`)はない。一致しないケースはテストの失敗として表れる。

### 10.5 仕様と TS 参照実装の相違のうち、TS に従った点

- `criticalExtensions` が空でなければ(拡張のハンドラがないので)常に `unsupported-critical-extension`。`extension-requirement-failed` は拡張のハンドラがないので返さない(TS 版も同じ)。
- Subject の `name` は空文字列を受理する(仕様は最大 255 byte・制御文字とパス区切りの禁止のみ。署名依頼の作成側 `ValidName` は従来どおり空を拒否する)。
- `signer-period-self-declared`(署名者の一覧の有効期間を自己申告の時刻で照合した注意)は、仕様 §6.6 の注意コードの一覧にないが TS 版が返すので同じに返す。
- 判定時刻 t が決まらない票(時刻証明が全て不合格)では、Grant の判定と署名者の一覧の照合を行わない(`grant.valid` を省略)。
- ローカルの失効文書の不正は `error`(`invalid-revocation`)、束に収められたものは `invalid`。
- 結果の `notices` / `exclusions` は重複を除いてコードの辞書順、`decisions` は decisionId 順、`parties` と `contents` は提案の順。

