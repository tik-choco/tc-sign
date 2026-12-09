package keystore

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/tik-choco/tc-sign/internal/didkey"
	"github.com/zalando/go-keyring"
)

// 旧名 tc-sign で保存した鍵を読めるよう、サービス名は変えていません。
const keychainService = "tc-sign"

// 自動選択でパスワード方式に切り替えるのは、キーチェーンへの保存に失敗した場合だけです。
var ErrKeychainUnavailable = errors.New("キーチェーンに保存できません")

func keychainAccount(dir, did string) (string, error) {
	path, err := filepath.Abs(dir)
	if err != nil {
		return "", fmt.Errorf("鍵ストアの絶対パスを取得できません: %w", err)
	}
	if runtime.GOOS == "windows" {
		path = strings.ToLower(path)
	}
	hash := sha256.Sum256([]byte(path))
	return fmt.Sprintf("%s@%x", did, hash[:8]), nil
}

func loadKeychainIdentity(dir string, document Document) (didkey.Identity, error) {
	account, err := keychainAccount(dir, document.DID)
	if err != nil {
		return didkey.Identity{}, err
	}
	secret, err := keyring.Get(keychainService, account)
	if errors.Is(err, keyring.ErrNotFound) {
		return didkey.Identity{}, errors.New("キーチェーンに鍵が見つかりません（鍵ストアの場所と OS のユーザーを確認してください）")
	}
	if err != nil {
		return didkey.Identity{}, fmt.Errorf("キーチェーンから鍵を読み込めません: %w", err)
	}
	plain := []byte(secret)
	defer clear(plain)
	id, err := checkIdentity(document, plain)
	if err != nil {
		return didkey.Identity{}, fmt.Errorf("キーチェーンの鍵文書: %w", err)
	}
	return id, nil
}

func saveKeychainIdentity(dir string, document Document, plain []byte) (func() error, error) {
	account, err := keychainAccount(dir, document.DID)
	if err != nil {
		return nil, err
	}
	// 同じ DID を再取り込みしても、退避済みの identity.json が参照する
	// エントリを上書きしないようにします。
	secret, err := keyring.Get(keychainService, account)
	switch {
	case err == nil:
		existing := []byte(secret)
		defer clear(existing)
		id, err := checkIdentity(document, existing)
		if err != nil {
			return nil, fmt.Errorf("%w: 同じアカウントに異なる鍵文書があります", ErrKeychainUnavailable)
		}
		clear(id.PrivateKey)
		return nil, nil
	case !errors.Is(err, keyring.ErrNotFound):
		return nil, fmt.Errorf("%w: %w", ErrKeychainUnavailable, err)
	}
	if err := keyring.Set(keychainService, account, string(plain)); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrKeychainUnavailable, err)
	}
	return func() error {
		if err := keyring.Delete(keychainService, account); err != nil && !errors.Is(err, keyring.ErrNotFound) {
			return fmt.Errorf("新規キーチェーンエントリの削除に失敗しました: %w", err)
		}
		return nil
	}, nil
}

func deleteKeychainIdentity(dir, did string) error {
	account, err := keychainAccount(dir, did)
	if err != nil {
		return err
	}
	if err := keyring.Delete(keychainService, account); err != nil && !errors.Is(err, keyring.ErrNotFound) {
		return fmt.Errorf("キーチェーンのエントリ（service: %s, account: %s）を削除できません: %w", keychainService, account, err)
	}
	return nil
}
