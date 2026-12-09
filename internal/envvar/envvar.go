// Package envvar は mistsign の環境変数を読みます。
//
// 旧名 tc-sign の環境変数 (TC_SIGN_*) も互換のために読みます。
// 新しい名前 (MISTSIGN_*) が設定されていれば、値が空でもそちらを優先します。
package envvar

import "os"

const (
	Prefix       = "MISTSIGN_"
	LegacyPrefix = "TC_SIGN_"
)

// Get は MISTSIGN_<name> の値を返します。設定されていなければ TC_SIGN_<name> の値を返します。
func Get(name string) string {
	if v, ok := os.LookupEnv(Prefix + name); ok {
		return v
	}
	return os.Getenv(LegacyPrefix + name)
}
