//go:build js

package timestamp

import (
	"context"
	"errors"
)

// Request は WASM(検証ページ)では使えません。TSA への要求は CLI だけが行います。
//
// net/http を WASM に含めないよう、通常のビルドの Request(request.go)とは別に用意しています。
// 引数の型を net/http に依存させないため、client は any で受け取ります(既存のテストを
// 変えずにビルドできるようにするためで、値は使いません)。
func Request(ctx context.Context, client any, rawURL string, digest [32]byte) ([]byte, error) {
	return nil, errors.New("時刻証明の取得は WASM では使えません")
}
