package envvar

import (
	"os"
	"testing"
)

func TestGetPrefersNewName(t *testing.T) {
	t.Setenv("MISTSIGN_HOME", "new")
	t.Setenv("TC_SIGN_HOME", "old")
	if got := Get("HOME"); got != "new" {
		t.Fatalf("Get = %q, want new", got)
	}
	// 新しい名前が空で設定されていれば、旧名は使いません。
	t.Setenv("MISTSIGN_HOME", "")
	if got := Get("HOME"); got != "" {
		t.Fatalf("Get = %q, want empty", got)
	}
}

func TestGetFallsBackToLegacyName(t *testing.T) {
	// t.Setenv で終了時の復元を登録してから消します。
	t.Setenv("MISTSIGN_TSA", "")
	if err := os.Unsetenv("MISTSIGN_TSA"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TC_SIGN_TSA", "https://tsa.example.invalid")
	if got := Get("TSA"); got != "https://tsa.example.invalid" {
		t.Fatalf("Get = %q, want legacy value", got)
	}
}
