# 検証ページの E2E テスト(Playwright)

検証ページ(`web/dist/`)を `http://127.0.0.1:4173/tc-sign/` で配信し、Chromium・Firefox・WebKit・WebKit(iPhone 15)で検証の動作、共有ストレージの状態、CSP による接続遮断を確かめます。通常のテストはループバックだけを使います。

## 実行手順

リポジトリのルートディレクトリで順に実行します。

```sh
# 1. 検証ページと mistsign.wasm をビルドする
go run ./web/build -base http://127.0.0.1:4173/tc-sign/

# 2. テスト用の入力ファイルを生成する(既定の大きなファイルは 32 MiB)
#    大きいサイズを試す場合は MISTSIGN_E2E_LARGE_MB=256 のように指定します
go run ./web/e2e/fixtures

# 3. E2E テストの依存とブラウザを取得する(ネットワーク接続はこの手順だけ)
cd web/e2e
npm ci
npx playwright install chromium firefox webkit

# 4. テストを実行する(ネットワークに接続しない)
npx playwright test
```

Linux(CI など)でシステムライブラリも合わせて入れる場合は、`npx playwright install --with-deps chromium firefox webkit` を使います。

ポートを変える場合は、`-base` と Playwright 実行時の環境変数 `PORT` をそろえてください。遮断テストは、同じオリジンの `/tc-note/probe` に対する要求が CSP で止まり、静的サーバーへの到達件数が 0 件であることを確認します。

## 公開後に手動で確かめる

上の手順で入力ファイルを生成し、Playwright とブラウザを用意してから `web/e2e` で実行します。

```sh
MISTSIGN_E2E_BASE_URL=https://tik-choco.github.io/tc-sign/ npx playwright test
```

PowerShell では次のように実行します。

```powershell
$env:MISTSIGN_E2E_BASE_URL = 'https://tik-choco.github.io/tc-sign/'
npx playwright test
Remove-Item Env:MISTSIGN_E2E_BASE_URL
```

このモードはローカルサーバーを起動せず、公開 URL で `csp.spec.mjs` と `verify.spec.mjs` を実行します。検証には手元で生成した入力ファイルを使います。Playwright の `route` でベース URL の下の HTTP 要求だけを通し、範囲外の要求を止めて記録します。遮断テストでは `example.invalid` と同じオリジンの `/tc-note/` への通信が CSP 違反として記録され、`route` に配信範囲外の要求が届かないことを確かめます。
