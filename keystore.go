package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"filippo.io/age"
	"filippo.io/age/armor"
)

type identity struct {
	DID        string
	CreatedAt  string
	PrivateKey ed25519.PrivateKey
}

// 0 は age の既定値を使います。テストでは小さい値に差し替えます。
var scryptWorkFactor int

func keyStorePath(explicit string) (string, error) {
	if explicit != "" {
		return explicit, nil
	}
	if dir := os.Getenv("TC_SIGN_HOME"); dir != "" {
		return dir, nil
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "tc-sign"), nil
}

func marshalIdentity(id identity) ([]byte, error) {
	if len(id.PrivateKey) != ed25519.PrivateKeySize || didFromPublicKey(id.PrivateKey.Public().(ed25519.PublicKey)) != id.DID {
		return nil, errors.New("DID と秘密鍵が一致しません")
	}
	public, err := json.Marshal(struct {
		DID                string `json:"did"`
		Method             string `json:"method"`
		KeyType            string `json:"keyType"`
		PublicKeyMultibase string `json:"publicKeyMultibase"`
		CreatedAt          string `json:"createdAt"`
	}{id.DID, "did:key", "Ed25519", strings.TrimPrefix(id.DID, "did:key:"), id.CreatedAt})
	if err != nil {
		return nil, err
	}
	encoded := encodePKCS8(id.PrivateKey)
	defer clear(encoded)
	output := make([]byte, 0, len(public)+len(encoded)+24)
	output = append(output, public[:len(public)-1]...)
	output = append(output, `,"privateKeyPkcs8":"`...)
	output = append(output, encoded...)
	output = append(output, '"', '}')
	return output, nil
}

func isIdentityEnvelope(data []byte) bool {
	var fields map[string]json.RawMessage
	defer func() {
		for _, raw := range fields {
			clear(raw)
		}
	}()
	if validateJSONCharacters(data) != nil || json.Unmarshal(data, &fields) != nil {
		return false
	}
	_, wrapped := fields["envelope"]
	_, bare := fields["cipherText"]
	return wrapped || bare
}

func importIdentity(data, passphrase []byte) (identity, error) {
	if len(data) > maxKeyInputSize {
		return identity{}, errors.New("鍵の入力は 64 KiB 以下にしてください")
	}
	if err := validateJSONCharacters(data); err != nil {
		return identity{}, err
	}

	var fields map[string]json.RawMessage
	defer func() {
		for _, raw := range fields {
			clear(raw)
		}
	}()
	if err := json.Unmarshal(data, &fields); err != nil {
		key, err := parsePKCS8(bytes.TrimSpace(data))
		if err != nil {
			return identity{}, errors.New("鍵文書または PKCS#8 の形式が不正です")
		}
		return identity{DID: didFromPublicKey(key.Public().(ed25519.PublicKey)), PrivateKey: key}, nil
	}
	raw, wrapped := fields["envelope"]
	_, bare := fields["cipherText"]
	if wrapped || bare {
		if bare && wrapped {
			return identity{}, errors.New("暗号化された鍵の形式が曖昧です")
		}
		if !wrapped {
			raw = data
		}
		var p encryptedPayload
		if json.Unmarshal(raw, &p) != nil {
			return identity{}, errors.New("暗号化された鍵の形式が不正です")
		}
		plain, err := decryptEnvelope(p, passphrase)
		if err != nil {
			return identity{}, err
		}
		defer clear(plain)
		id, err := parseIdentityDocument(plain)
		if err != nil {
			return identity{}, err
		}
		var did string
		if wrapped && (json.Unmarshal(fields["did"], &did) != nil || did != id.DID) {
			clear(id.PrivateKey)
			return identity{}, errors.New("書き出しデータの DID と鍵が一致しません")
		}
		return id, nil
	}
	return identityFromFields(fields)
}

func parseIdentityDocument(data []byte) (identity, error) {
	if len(data) > maxKeyInputSize {
		return identity{}, errors.New("復号した鍵文書は 64 KiB 以下にしてください")
	}
	if err := validateJSONCharacters(data); err != nil {
		return identity{}, err
	}

	var fields map[string]json.RawMessage
	defer func() {
		for _, raw := range fields {
			clear(raw)
		}
	}()
	if json.Unmarshal(data, &fields) != nil || fields == nil {
		return identity{}, errors.New("鍵文書の JSON が不正です")
	}
	return identityFromFields(fields)
}

func identityFromFields(fields map[string]json.RawMessage) (identity, error) {
	var der []byte
	defer func() { clear(der) }()
	var did string
	raw := bytes.TrimSpace(fields["privateKeyPkcs8"])
	if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &der) != nil || json.Unmarshal(fields["did"], &did) != nil {
		return identity{}, errors.New("鍵文書に DID と PKCS#8 が必要です")
	}
	key, err := parsePKCS8DER(der)
	if err != nil {
		return identity{}, errors.New("PKCS#8 の形式が不正です")
	}
	actual := didFromPublicKey(key.Public().(ed25519.PublicKey))
	if actual != did {
		clear(key)
		return identity{}, errors.New("DID と秘密鍵が一致しません")
	}
	for name, expected := range map[string]string{"method": "did:key", "keyType": "Ed25519", "publicKeyMultibase": strings.TrimPrefix(did, "did:key:")} {
		if raw, ok := fields[name]; ok {
			var value string
			if json.Unmarshal(raw, &value) != nil || value != expected {
				clear(key)
				return identity{}, fmt.Errorf("鍵文書の %s が鍵と一致しません", name)
			}
		}
	}
	var created string
	_ = json.Unmarshal(fields["createdAt"], &created)
	return identity{DID: did, CreatedAt: created, PrivateKey: key}, nil
}

type keyStoreDocument struct {
	Type      string `json:"type"`
	Version   int    `json:"v"`
	DID       string `json:"did"`
	CreatedAt string `json:"createdAt"`
	Key       string `json:"key"`
}

func readKeyStore(dir string) (keyStoreDocument, error) {
	var document keyStoreDocument
	data, err := readInput(filepath.Join(dir, "identity.json"), nil)
	if err != nil {
		return document, err
	}
	if err := validateJSONCharacters(data); err != nil {
		return document, err
	}
	if json.Unmarshal(data, &document) != nil || document.Type != "tc-sign:keystore" || document.Version != 1 || document.Key == "" {
		return document, errors.New("identity.json の形式が不正です")
	}
	if _, err := publicKeyFromDID(document.DID); err != nil {
		return document, errors.New("identity.json の DID が不正です")
	}
	return document, nil
}

func readDID(dir string) (string, error) {
	document, err := readKeyStore(dir)
	return document.DID, err
}

func loadIdentity(dir string, password []byte) (identity, error) {
	if len(password) == 0 {
		return identity{}, errors.New("空のパスワードは使えません")
	}
	document, err := readKeyStore(dir)
	if err != nil {
		return identity{}, err
	}
	secret, err := age.NewScryptIdentity(string(password))
	if err != nil {
		return identity{}, errors.New("パスワードを読み込めません")
	}
	secret.SetMaxWorkFactor(20)
	reader, err := age.Decrypt(armor.NewReader(strings.NewReader(document.Key)), secret)
	if err != nil {
		return identity{}, errors.New("鍵を復号できません（パスワード、形式、破損を確認してください）")
	}
	plain, err := readLimitedInput(reader)
	defer clear(plain)
	if err != nil {
		return identity{}, fmt.Errorf("暗号化された鍵の完全性または上限を確認できません: %w", err)
	}
	id, err := parseIdentityDocument(plain)
	if err != nil {
		return identity{}, err
	}
	if document.DID != id.DID || document.CreatedAt != id.CreatedAt {
		clear(id.PrivateKey)
		return identity{}, errors.New("identity.json の DID または createdAt と復号した鍵が一致しません")
	}
	return id, nil
}

func lockKeyStore(dir string) (func(), error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, ".lock")
	lock, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("他の tc-sign が動いていなければ %s を削除してください", path)
		}
		return nil, err
	}
	if err := lock.Close(); err != nil {
		os.Remove(path)
		return nil, err
	}
	return func() { os.Remove(path) }, nil
}

func saveIdentity(dir string, id identity, password []byte, force bool) error {
	if len(password) == 0 {
		return errors.New("空のパスワードは使えません")
	}
	plain, err := marshalIdentity(id)
	if err != nil {
		return err
	}
	defer clear(plain)
	if len(plain) > maxKeyInputSize {
		return errors.New("鍵文書は 64 KiB 以下にしてください")
	}
	recipient, err := age.NewScryptRecipient(string(password))
	if err != nil {
		return errors.New("パスワードを読み込めません")
	}
	if scryptWorkFactor != 0 {
		recipient.SetWorkFactor(scryptWorkFactor)
	}
	var encrypted bytes.Buffer
	armored := armor.NewWriter(&encrypted)
	writer, err := age.Encrypt(armored, recipient)
	if err != nil {
		return err
	}
	if _, err = writer.Write(plain); err != nil {
		return err
	}
	if err = writer.Close(); err != nil {
		return err
	}
	if err = armored.Close(); err != nil {
		return err
	}
	data, err := json.MarshalIndent(keyStoreDocument{"tc-sign:keystore", 1, id.DID, id.CreatedAt, encrypted.String()}, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if len(data) > maxKeyInputSize {
		return errors.New("鍵ストアは 64 KiB 以下にしてください")
	}
	unlock, err := lockKeyStore(dir)
	if err != nil {
		return err
	}
	defer unlock()
	path := filepath.Join(dir, "identity.json")
	old, err := readInput(path, nil)
	exists := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if exists && !force {
		return errors.New("鍵が既にあります。作り直す場合は --force を指定してください")
	}
	delegationPath := filepath.Join(dir, "delegation.json")
	var delegationBackup string
	if force {
		suffix := ".bak-" + time.Now().UTC().Format("20060102T150405.000000000Z")
		if exists {
			if err := writeExclusive(path+suffix, old, 0600); err != nil {
				return fmt.Errorf("既存鍵の退避: %w", err)
			}
		}
		if _, err := os.Stat(delegationPath); err == nil {
			delegationBackup = delegationPath + suffix
			if err := os.Rename(delegationPath, delegationBackup); err != nil {
				return fmt.Errorf("既存委任の退避: %w", err)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err := writeAtomic(path, data, 0600); err != nil {
		if delegationBackup != "" {
			return errors.Join(err, os.Rename(delegationBackup, delegationPath))
		}
		return err
	}
	return nil
}

// 完成した一時ファイルを排他的に確保した出力先へ公開します。
func writeExclusive(filename string, data []byte, mode os.FileMode) (err error) {
	reserved, err := os.OpenFile(filename, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if err = reserved.Close(); err != nil {
		os.Remove(filename)
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, os.Remove(filename))
		}
	}()
	return writeAtomic(filename, data, mode)
}

func writeAtomic(filename string, data []byte, mode os.FileMode) (err error) {
	temp, err := os.CreateTemp(filepath.Dir(filename), ".tc-sign-")
	if err != nil {
		return err
	}
	name := temp.Name()
	defer os.Remove(name)
	defer temp.Close()
	if err = temp.Chmod(mode); err != nil {
		return err
	}
	if _, err = temp.Write(data); err != nil {
		return err
	}
	if err = temp.Sync(); err != nil {
		return err
	}
	if err = temp.Close(); err != nil {
		return err
	}
	return os.Rename(name, filename)
}

func loadDelegation(dir string) (map[string]any, error) {
	data, err := readInput(filepath.Join(dir, "delegation.json"), nil)
	if err != nil {
		return nil, err
	}
	var d map[string]any
	if validateJSONCharacters(data) != nil || json.Unmarshal(data, &d) != nil || d == nil {
		return nil, errors.New("委任ファイルの JSON が不正です")
	}
	return d, nil
}

// 委任は仕様の 6 フィールドだけを保存する。未知のフィールドは署名対象外なので持ち越さない。
func delegationFields(d map[string]any) map[string]any {
	fields := make(map[string]any, 6)
	for _, key := range []string{"v", "root", "leaf", "iat", "exp", "sig"} {
		if value, ok := d[key]; ok {
			fields[key] = value
		}
	}
	return fields
}

func saveDelegation(dir string, d map[string]any) error {
	data, err := json.MarshalIndent(delegationFields(d), "", "  ")
	if err != nil {
		return err
	}
	if len(data)+1 > maxKeyInputSize {
		return errors.New("委任ファイルは 64 KiB 以下にしてください")
	}
	if err = os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	return writeAtomic(filepath.Join(dir, "delegation.json"), append(data, '\n'), 0600)
}

func unlinkDelegation(dir string) error {
	unlock, err := lockKeyStore(dir)
	if err != nil {
		return err
	}
	defer unlock()
	err = os.Remove(filepath.Join(dir, "delegation.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
