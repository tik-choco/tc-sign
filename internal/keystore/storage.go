package keystore

import (
	"errors"
	"fmt"
	"path/filepath"

	"github.com/tik-choco/tc-sign/internal/fileio"
)

// ChangeStorage は DID と委任を変えずに保存方式だけを切り替えます。
// readPassword は復号時には confirm=false、新規暗号化時には confirm=true で呼びます。
func ChangeStorage(dir, storage string, readPassword func(confirm bool) ([]byte, error)) (changed bool, err error) {
	if storage != StorageKeychain && storage != StoragePassword {
		return false, errors.New("保存方式は keychain または password を指定してください")
	}
	unlock, err := Lock(dir)
	if err != nil {
		return false, err
	}
	defer unlock()
	document, err := Read(dir)
	if err != nil {
		return false, err
	}
	if document.Storage == storage {
		return false, nil
	}
	var password []byte
	if document.Storage == StoragePassword {
		password, err = readPassword(false)
		if err != nil {
			return false, err
		}
		defer clear(password)
	}
	id, err := loadIdentity(dir, document, password)
	if err != nil {
		return false, err
	}
	defer clear(id.PrivateKey)
	if storage == StoragePassword {
		password, err = readPassword(true)
		if err != nil {
			return false, err
		}
		defer clear(password)
	}
	data, cleanup, err := prepareDocument(dir, id, storage, password)
	if err != nil {
		return false, err
	}
	defer func() {
		if !changed && err != nil && cleanup != nil {
			err = errors.Join(err, cleanup())
		}
	}()
	if err := fileio.WriteAtomic(filepath.Join(dir, "identity.json"), data, 0600); err != nil {
		return false, err
	}
	// 暗号化した鍵の書き出しが完了してから、旧エントリを削除します。
	if storage == StoragePassword {
		if err := deleteKeychainIdentity(dir, id.DID); err != nil {
			return true, fmt.Errorf("パスワード方式への移行は完了しましたが、旧エントリが残っています: %w", err)
		}
	}
	return true, nil
}
