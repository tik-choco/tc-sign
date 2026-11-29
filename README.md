# tc-sign

Go製のファイル電子署名CLIです。ファイルのSHA-256とサイズをEd25519で署名し、分離署名を `.tcsig` に保存します。鍵はmistl / mistseedと同じ `did:key` を使います。mistlのルートDIDから委任を受けると、署名に委任を添付できます。

## ビルド

Go 1.26以上を使用します。初回は依存ライブラリのダウンロードにインターネット接続が必要です。

```powershell
go build -o tc-sign.exe ./cmd/tc-sign
.\tc-sign.exe --help
```

Linux / macOS

```sh
go build -o tc-sign ./cmd/tc-sign
./tc-sign --help
```

## インストール

Go 1.26以上を使用します。リポジトリを取得せずにインストールするには、次のコマンドを実行します。

```sh
go install github.com/tik-choco/tc-sign/cmd/tc-sign@latest
```

ソースからインストールする場合は、リポジトリのルートディレクトリで実行します。`just install` でも同じ操作ができます。

```sh
go install ./cmd/tc-sign
```

インストール先は `go env GOBIN` で確認できます。GOBINが空の場合は、GOPATH（`go env GOPATH`）の最初のディレクトリの `bin` が使われます。このディレクトリをPATHに登録すると、どのディレクトリからでも `tc-sign` を実行できます。以下は現在のPowerShellでPATHに追加する例です。

```powershell
$goBin = go env GOBIN
if (-not $goBin) {
    $goBin = Join-Path ((go env GOPATH) -split [IO.Path]::PathSeparator)[0] "bin"
}
$env:Path = "$goBin;$env:Path"
tc-sign --help
```

次回以降も有効にするには、OSの環境変数の設定でインストール先をPATHに追加してください。

## 使い方

以下はPowerShellの例です。

```powershell
# 署名鍵を作成
tc-sign key generate
tc-sign key show

# 署名を作成 → report.pdf.tcsig
tc-sign .\report.pdf
tc-sign sign -o .\review.tcsig --comment "レビュー済み" .\report.pdf

# 署名を検証
tc-sign .\report.pdf.tcsig
tc-sign verify --sig .\review.tcsig --json .\report.pdf

tc-sign version
tc-sign --help
```

通常ファイルは署名します。末尾が `.tcsig` のファイルは大文字小文字を区別せず検証し、壊れた署名も検証エラーにします。拡張子を変えた署名は、1 MiB以内のJSONにある `type` で検出し、自動検証では署名時のファイル名を使って同じディレクトリを探します。別の場所にある対象は `tc-sign verify --sig 署名ファイル 対象ファイル` で指定します。実行する操作は標準エラーに表示します。

オプションは入力パスより前に指定します。`-` で始まる入力名には `--` を付けます。`sign`、`verify`、`key`、`help`、`version` という名前の入力は `.\sign` のようにパスで指定します。既存の出力先は上書きしません。

鍵ストアは `--keystore ディレクトリ`、環境変数 `TC_SIGN_HOME`、OSのユーザー設定ディレクトリ内の `tc-sign` の順に選びます。例えば `tc-sign key show --keystore .\keys` で別の鍵を表示できます。

### 鍵の保存方式

`key generate` と `key import` は `--storage auto|keychain|password` で保存方式を選べます。`key show` で現在の保存方式を確認できます（`--json` では `storage` が `keychain` または `password` になります）。

- `auto`（既定）: `--password-file` の指定があればパスワード方式、なければOSのキーチェーンに保存します。キーチェーンが使えない場合は標準エラーに案内を表示し、パスワード方式に切り替えます。
- `keychain`: Windowsの資格情報マネージャー、macOSのキーチェーン、LinuxのSecret Serviceを使います。利用できなければエラーになります。署名、委任の発行、鍵の書き出しで鍵ストア用パスワードは不要です。
- `password`: 従来どおりageで暗号化して保存します。対話で新しいパスワードを設定するときは2回入力します。以前作成した鍵もこの方式として読み込みます。

既存の鍵はDIDと委任を変えずに保存方式を移行できます。

```powershell
# 既存のパスワードを入力してキーチェーンに移行
tc-sign key storage keychain
# 新しいパスワードを2回入力してパスワード方式に戻す
tc-sign key storage password
```

移行時も `--password-file` を指定できます（キーチェーンへ移すときは既存のパスワード、パスワード方式へ移すときは新しいパスワード）。既に指定した方式なら何も変更しません。パスワード方式に戻した後はキーチェーンから鍵を削除します。

キーチェーンの鍵はOSのログインで保護されます。ルート鍵ではなく期限付きで委任を受けたleaf鍵を使うと、rootとしての権限を委任の有効期限までに限定できます。ただし署名日時は自己申告なので、実際の署名時刻が期限内である証明にはなりません。CIなどの自動実行ではパスワード方式を使ってください。

既存の鍵を置き換える場合は `--force` を指定すると、古い `identity.json` と `delegation.json` をそれぞれ `.bak-<UTC時刻>` に退避します。新しい鍵では旧委任を引き継ぎません。キーチェーンにある旧鍵は退避ファイルから参照できるように残します。キーチェーン方式の鍵はOSのユーザーと鍵ストアの絶対パスに結び付くので、ディレクトリを移動したり別の端末へ移す場合は、事前にパスワード方式へ移行するか `key export` で鍵を取り出してください。

### 自動実行

CIなどで対話端末がない場合は、鍵の作成・取り込みに `--storage password`（または `--password-file` を指定した `auto`）を使います。パスワード方式では `--password-file` でパスワードファイルを指定します。ファイルは最大4096バイトです。末尾の改行1個（LF / CRLF）を除去し、ほかの空白はそのまま使います。BOMなしUTF-8で作成し、読み取り権限を制限してください。

```powershell
tc-sign key generate --storage password --password-file C:\path\to\password.txt
tc-sign sign --password-file C:\path\to\password.txt .\report.pdf
tc-sign verify --json .\report.pdf
```

## mistlとの紐づけ手順

### mistlのルートDIDから委任を受け取る

```powershell
tc-sign key generate
$leaf = tc-sign key did
mistl key delegate --leaf $leaf | tc-sign key link -
tc-sign key show
tc-sign sign .\report.pdf
tc-sign verify --expect <ルートDID> .\report.pdf.tcsig
```

`<ルートDID>` は実際のDIDに置き換えます。`--expect` には有効な委任のrootまたは署名鍵のleafを指定できます。残り7日未満になると、署名時に更新を促す注意を表示します。有効な委任に更新するには再度 `key link` を実行します。委任の添付を省くには `sign --no-delegation`、リンクを解除するには `key unlink` を使います。

### tc-signの鍵をルートにして委任を発行する

```powershell
tc-sign key delegate --leaf <委任先DID> --ttl 60d
```

委任のJSONを標準出力に書き出します。`--ttl` は既定で60日です。日数の整数か `s`、`m`、`h`、`d` を付けた整数を使い、1〜365日の範囲で指定します。

### 鍵の取り込みと書き出し

```powershell
# mistl側で MISTL_KEY_PASSPHRASE を設定して実行
mistl key export --out .\mistl-key.json
tc-sign key import .\mistl-key.json
tc-sign key export -o .\mistl-backup.json
mistl key import .\mistl-backup.json
```

取り込める形式は、mistseedのDidIdentity JSON、`mistl key export` の暗号化JSON、mistlの `key.pkcs8.b64` です。書き出しはトップレベルに `cipherText` を持つ EncryptedPayload です。取り込みは互換用の `{did, envelope}` も受け付け、外側の DID を照合します。入力はファイル・標準入力とも64 KiBまでです。`key import -` は標準入力から読み込みます。`key export` は `-o` を省略すると標準出力に書き出します。暗号化された鍵の取り込み・書き出しには、鍵ストア用とは別のパスフレーズを指定できます。書き出し用は8文字以上必要です。自動実行では `--import-passphrase-file` と `--export-passphrase-file` を使います。mistl側は同じ転送用パスフレーズを `MISTL_KEY_PASSPHRASE` に設定します。mistlから取り込むときはmistlの書き出し用とtc-signの取り込み用、mistlへ渡すときはtc-signの書き出し用とmistlの取り込み用を一致させてください。

## 形式と動作

- `.tcsig` はJSONです。`signature` を除く全フィールドを安定文字列化し、Ed25519で署名します。委任の削除や差し替えでも署名は無効になります。
- 対象の内容を先頭から読み、ファイルサイズとSHA-256を検証します。ファイル名の差異は注意として表示します。対象には通常ファイルを指定してください。
- 帰属先は委任が有効ならroot、無効なら署名鍵のleafです。有効期間の判定には署名に含まれる `signedAt` を使います。この時刻は署名者の自己申告であり、委任の期限内に実際に署名したことをタイムスタンプ局が証明するものではありません。
- 鍵ストアは `identity.json` に公開DID・作成日時と保存方式を記録し、リンク時は `delegation.json` に公開委任を保存します。キーチェーン方式では秘密鍵はキーチェーンだけに置き、パスワード方式では `identity.json` にageのASCII armorで暗号化した鍵を保存します。`key show` はパスワードなしで作成日時と保存方式を表示します。暗号化のscryptコストはageの既定値で、復号時のwork factorは20を上限にします。mistl形式の書き出しはPBKDF2-SHA256とAES-256-GCMを使います。
- 終了コードは成功が `0`、使い方や入出力などのエラーが `1`、署名・ファイル内容・期待DIDの不一致などによる検証失敗が `2` です。

## 開発時の検証

テストは一時ディレクトリに鍵ストアとファイルを作成し、キーチェーンはモックを使います。手動で鍵や署名を試す場合も `TC_SIGN_HOME` を一時ディレクトリに設定してください。実際のキーチェーンにエントリを作成したくない場合は、パスワード方式を指定してください。

```sh
go build ./...
go vet ./...
go test ./...
gofmt -l .
```

`just check` でも静的解析、テスト、ビルドを実行できます。mistlの互換ベクタ、鍵の取り込みと書き出し、ファイル署名、委任の検証、改ざん、操作の自動判定、出力先と既存鍵の保護、キーチェーンへの保存と保存方式の移行をテストします。
