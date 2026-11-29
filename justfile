set windows-shell := ["powershell.exe", "-NoLogo", "-NoProfile", "-Command"]

# レシピの一覧を表示します。
default:
    just --list

# CLI をビルドします。
build:
    go build ./cmd/tc-sign

# テストを実行します。
test:
    go test ./...

# Go の静的解析を実行します。
vet:
    go vet ./...

# 静的解析、テスト、ビルドを順に実行します。
check: vet test build

# CLI を Go の bin ディレクトリにインストールします。
install:
    go install ./cmd/tc-sign
