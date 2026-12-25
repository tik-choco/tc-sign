package keystore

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

	"github.com/tik-choco/tc-sign/internal/didkey"
	"github.com/tik-choco/tc-sign/internal/envvar"
	"github.com/tik-choco/tc-sign/internal/fileio"
	"github.com/tik-choco/tc-sign/internal/grant"
	"github.com/tik-choco/tc-sign/internal/jsoninput"
	"github.com/tik-choco/tc-sign/internal/sign"
)

// 0 は age の既定値を使います。テストでは小さい値に差し替えます。
var ScryptWorkFactor int

func Path(explicit string) (string, error) {
	if explicit != "" {
		return explicit, nil
	}
	if dir := envvar.Get("HOME"); dir != "" {
		return dir, nil
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	// 旧名 tc-sign の鍵ストアをそのまま使えるよう、ディレクトリ名は変えていません。
	return filepath.Join(dir, "tc-sign"), nil
}

func MarshalIdentity(id didkey.Identity) ([]byte, error) {
	if len(id.PrivateKey) != ed25519.PrivateKeySize || didkey.FromPublicKey(id.PrivateKey.Public().(ed25519.PublicKey)) != id.DID {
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

func IsEnvelope(data []byte) bool {
	var fields map[string]json.RawMessage
	defer func() {
		for _, raw := range fields {
			clear(raw)
		}
	}()
	if jsoninput.ValidateCharacters(data) != nil || json.Unmarshal(data, &fields) != nil {
		return false
	}
	_, wrapped := fields["envelope"]
	_, bare := fields["cipherText"]
	return wrapped || bare
}

func Import(data, passphrase []byte) (didkey.Identity, error) {
	if len(data) > jsoninput.MaxKeySize {
		return didkey.Identity{}, errors.New("鍵の入力は 64 KiB 以下にしてください")
	}
	if err := jsoninput.ValidateCharacters(data); err != nil {
		return didkey.Identity{}, err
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
			return didkey.Identity{}, errors.New("鍵文書または PKCS#8 の形式が不正です")
		}
		return didkey.Identity{DID: didkey.FromPublicKey(key.Public().(ed25519.PublicKey)), PrivateKey: key}, nil
	}
	raw, wrapped := fields["envelope"]
	_, bare := fields["cipherText"]
	if wrapped || bare {
		if bare && wrapped {
			return didkey.Identity{}, errors.New("暗号化された鍵の形式が曖昧です")
		}
		if !wrapped {
			raw = data
		}
		var p EncryptedPayload
		if json.Unmarshal(raw, &p) != nil {
			return didkey.Identity{}, errors.New("暗号化された鍵の形式が不正です")
		}
		plain, err := DecryptEnvelope(p, passphrase)
		if err != nil {
			return didkey.Identity{}, err
		}
		defer clear(plain)
		id, err := ParseIdentityDocument(plain)
		if err != nil {
			return didkey.Identity{}, err
		}
		var did string
		if wrapped && (json.Unmarshal(fields["did"], &did) != nil || did != id.DID) {
			clear(id.PrivateKey)
			return didkey.Identity{}, errors.New("書き出しデータの DID と鍵が一致しません")
		}
		return id, nil
	}
	return identityFromFields(fields)
}

func ParseIdentityDocument(data []byte) (didkey.Identity, error) {
	if len(data) > jsoninput.MaxKeySize {
		return didkey.Identity{}, errors.New("復号した鍵文書は 64 KiB 以下にしてください")
	}
	if err := jsoninput.ValidateCharacters(data); err != nil {
		return didkey.Identity{}, err
	}

	var fields map[string]json.RawMessage
	defer func() {
		for _, raw := range fields {
			clear(raw)
		}
	}()
	if json.Unmarshal(data, &fields) != nil || fields == nil {
		return didkey.Identity{}, errors.New("鍵文書の JSON が不正です")
	}
	return identityFromFields(fields)
}

func identityFromFields(fields map[string]json.RawMessage) (didkey.Identity, error) {
	var der []byte
	defer func() { clear(der) }()
	var did string
	raw := bytes.TrimSpace(fields["privateKeyPkcs8"])
	if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &der) != nil || json.Unmarshal(fields["did"], &did) != nil {
		return didkey.Identity{}, errors.New("鍵文書に DID と PKCS#8 が必要です")
	}
	key, err := parsePKCS8DER(der)
	if err != nil {
		return didkey.Identity{}, errors.New("PKCS#8 の形式が不正です")
	}
	actual := didkey.FromPublicKey(key.Public().(ed25519.PublicKey))
	if actual != did {
		clear(key)
		return didkey.Identity{}, errors.New("DID と秘密鍵が一致しません")
	}
	for name, expected := range map[string]string{"method": "did:key", "keyType": "Ed25519", "publicKeyMultibase": strings.TrimPrefix(did, "did:key:")} {
		if raw, ok := fields[name]; ok {
			var value string
			if json.Unmarshal(raw, &value) != nil || value != expected {
				clear(key)
				return didkey.Identity{}, fmt.Errorf("鍵文書の %s が鍵と一致しません", name)
			}
		}
	}
	var created string
	_ = json.Unmarshal(fields["createdAt"], &created)
	return didkey.Identity{DID: did, CreatedAt: created, PrivateKey: key}, nil
}

type Document struct {
	Type      string `json:"type"`
	Version   int    `json:"v"`
	DID       string `json:"did"`
	CreatedAt string `json:"createdAt"`
	Storage   string `json:"storage"`
	Key       string `json:"key,omitempty"`
}

const (
	StoragePassword = "password"
	StorageKeychain = "keychain"
)

func Read(dir string) (Document, error) {
	var document Document
	data, err := jsoninput.Read(filepath.Join(dir, "identity.json"), nil)
	if err != nil {
		return document, err
	}
	if err := jsoninput.ValidateCharacters(data); err != nil {
		return document, err
	}
	// storage が省略された旧形式だけを password として扱います。
	var fields struct {
		Document
		Storage json.RawMessage `json:"storage"`
		Key     json.RawMessage `json:"key"`
	}
	if json.Unmarshal(data, &fields) != nil || fields.Type != "tc-sign:keystore" || fields.Version != 1 {
		return document, errors.New("identity.json の形式が不正です")
	}
	document = fields.Document
	if fields.Storage == nil {
		document.Storage = StoragePassword
	} else if json.Unmarshal(fields.Storage, &document.Storage) != nil {
		return document, errors.New("identity.json の storage が不正です")
	}
	switch document.Storage {
	case StoragePassword:
		if json.Unmarshal(fields.Key, &document.Key) != nil || document.Key == "" {
			return document, errors.New("identity.json に暗号化された鍵がありません")
		}
	case StorageKeychain:
		if fields.Key != nil {
			return document, errors.New("キーチェーン方式の identity.json に key は指定できません")
		}
	default:
		return document, errors.New("identity.json の storage が不明です")
	}
	if _, err := didkey.ToPublicKey(document.DID); err != nil {
		return document, errors.New("identity.json の DID が不正です")
	}
	return document, nil
}

func ReadDID(dir string) (string, error) {
	document, err := Read(dir)
	return document.DID, err
}

func LoadIdentity(dir string, password []byte) (didkey.Identity, error) {
	document, err := Read(dir)
	if err != nil {
		return didkey.Identity{}, err
	}
	return loadIdentity(dir, document, password)
}

// UnlockIdentity はパスワード方式の場合だけパスワードを取得します。
func UnlockIdentity(dir string, readPassword func() ([]byte, error)) (didkey.Identity, error) {
	document, err := Read(dir)
	if err != nil {
		return didkey.Identity{}, err
	}
	var password []byte
	if document.Storage == StoragePassword {
		password, err = readPassword()
		if err != nil {
			return didkey.Identity{}, err
		}
		defer clear(password)
	}
	return loadIdentity(dir, document, password)
}

func loadIdentity(dir string, document Document, password []byte) (didkey.Identity, error) {
	if document.Storage == StorageKeychain {
		return loadKeychainIdentity(dir, document)
	}
	if len(password) == 0 {
		return didkey.Identity{}, errors.New("空のパスワードは使えません")
	}
	secret, err := age.NewScryptIdentity(string(password))
	if err != nil {
		return didkey.Identity{}, errors.New("パスワードを読み込めません")
	}
	secret.SetMaxWorkFactor(20)
	reader, err := age.Decrypt(armor.NewReader(strings.NewReader(document.Key)), secret)
	if err != nil {
		return didkey.Identity{}, errors.New("鍵を復号できません（パスワード、形式、破損を確認してください）")
	}
	plain, err := jsoninput.ReadLimited(reader)
	defer clear(plain)
	if err != nil {
		return didkey.Identity{}, fmt.Errorf("暗号化された鍵の完全性または上限を確認できません: %w", err)
	}
	return checkIdentity(document, plain)
}

func checkIdentity(document Document, plain []byte) (didkey.Identity, error) {
	id, err := ParseIdentityDocument(plain)
	if err != nil {
		return didkey.Identity{}, err
	}
	if document.DID != id.DID || document.CreatedAt != id.CreatedAt {
		clear(id.PrivateKey)
		return didkey.Identity{}, errors.New("identity.json の DID または createdAt と鍵文書が一致しません")
	}
	return id, nil
}

func Lock(dir string) (func(), error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, ".lock")
	lock, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("他の mistsign が動いていなければ %s を削除してください", path)
		}
		return nil, err
	}
	if err := lock.Close(); err != nil {
		os.Remove(path)
		return nil, err
	}
	return func() { os.Remove(path) }, nil
}

func SaveIdentity(dir string, id didkey.Identity, password []byte, force bool) error {
	return saveIdentity(dir, id, StoragePassword, password, force)
}

func SaveKeychainIdentity(dir string, id didkey.Identity, force bool) error {
	return saveIdentity(dir, id, StorageKeychain, nil, force)
}

func newDocument(id didkey.Identity, storage string) Document {
	return Document{Type: "tc-sign:keystore", Version: 1, DID: id.DID, CreatedAt: id.CreatedAt, Storage: storage}
}

func encryptIdentity(plain, password []byte) (string, error) {
	if len(password) == 0 {
		return "", errors.New("空のパスワードは使えません")
	}
	recipient, err := age.NewScryptRecipient(string(password))
	if err != nil {
		return "", errors.New("パスワードを読み込めません")
	}
	if ScryptWorkFactor != 0 {
		recipient.SetWorkFactor(ScryptWorkFactor)
	}
	var encrypted bytes.Buffer
	armored := armor.NewWriter(&encrypted)
	writer, err := age.Encrypt(armored, recipient)
	if err != nil {
		return "", err
	}
	if _, err = writer.Write(plain); err != nil {
		return "", err
	}
	if err = writer.Close(); err != nil {
		return "", err
	}
	if err = armored.Close(); err != nil {
		return "", err
	}
	return encrypted.String(), nil
}

// prepareDocument はキーチェーンに新規エントリを作った場合だけ、失敗時の後始末を返します。
// 呼び出し側は鍵ストアのロックを保持します。
func prepareDocument(dir string, id didkey.Identity, storage string, password []byte) ([]byte, func() error, error) {
	plain, err := MarshalIdentity(id)
	if err != nil {
		return nil, nil, err
	}
	defer clear(plain)
	if len(plain) > jsoninput.MaxKeySize {
		return nil, nil, errors.New("鍵文書は 64 KiB 以下にしてください")
	}
	document := newDocument(id, storage)
	if storage == StoragePassword {
		document.Key, err = encryptIdentity(plain, password)
		if err != nil {
			return nil, nil, err
		}
	}
	data, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return nil, nil, err
	}
	data = append(data, '\n')
	if len(data) > jsoninput.MaxKeySize {
		return nil, nil, errors.New("鍵ストアは 64 KiB 以下にしてください")
	}
	var cleanup func() error
	if storage == StorageKeychain {
		cleanup, err = saveKeychainIdentity(dir, document, plain)
		if err != nil {
			return nil, nil, err
		}
	}
	return data, cleanup, nil
}

func saveIdentity(dir string, id didkey.Identity, storage string, password []byte, force bool) (err error) {
	unlock, err := Lock(dir)
	if err != nil {
		return err
	}
	defer unlock()
	path := filepath.Join(dir, "identity.json")
	old, err := jsoninput.Read(path, nil)
	exists := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if exists && !force {
		return errors.New("鍵が既にあります。作り直す場合は --force を指定してください")
	}
	data, cleanup, err := prepareDocument(dir, id, storage, password)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil && cleanup != nil {
			err = errors.Join(err, cleanup())
		}
	}()
	// 退避した Grant と委任は、書き込みに失敗したら元に戻す。
	type moved struct{ from, to string }
	var backups []moved
	restore := func(cause error) error {
		for _, m := range backups {
			cause = errors.Join(cause, os.Rename(m.to, m.from))
		}
		return cause
	}
	if force {
		suffix := ".bak-" + time.Now().UTC().Format("20060102T150405.000000000Z")
		if exists {
			if err := fileio.WriteExclusive(path+suffix, old, 0600); err != nil {
				return fmt.Errorf("既存鍵の退避: %w", err)
			}
		}
		for _, name := range linkedFiles {
			from := filepath.Join(dir, name)
			if err := os.Rename(from, from+suffix); err == nil {
				backups = append(backups, moved{from, from + suffix})
			} else if !errors.Is(err, os.ErrNotExist) {
				return restore(fmt.Errorf("既存の Grant の退避: %w", err))
			}
		}
	}
	if err := fileio.WriteAtomic(path, data, 0600); err != nil {
		return restore(err)
	}
	return nil
}

// legacyDelegationFile は旧形式の委任(DelegationV1)です。もう使いませんが、残っていれば案内します。
const legacyDelegationFile = "delegation.json"

func grantFile(use string) string { return "grant-" + use + ".json" }

// linkedFiles は、鍵に結び付いていて、鍵を作り直すと使えなくなるファイルです。
var linkedFiles = []string{grantFile(grant.FileSign), grantFile(grant.Agreement), legacyDelegationFile}

// LoadGrant は用途 use の Grant を読み込みます。なければ os.ErrNotExist を返します。
func LoadGrant(dir, use string) (map[string]any, error) {
	data, err := jsoninput.Read(filepath.Join(dir, grantFile(use)), nil)
	if err != nil {
		return nil, err
	}
	var g map[string]any
	if jsoninput.ValidateCharacters(data) != nil || json.Unmarshal(data, &g) != nil || g == nil {
		return nil, errors.New("Grant のファイルの JSON が不正です")
	}
	return g, nil
}

// SaveGrant は検査済みの Grant を、用途 use のものとして保存します。
func SaveGrant(dir, use string, g map[string]any) error {
	data, err := sign.PrettySignature(g)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	return fileio.WriteAtomic(filepath.Join(dir, grantFile(use)), data, 0600)
}

// HasLegacyDelegation は、旧形式の委任がリンクされたまま残っているかを返します。
func HasLegacyDelegation(dir string) (bool, error) {
	_, err := os.Lstat(filepath.Join(dir, legacyDelegationFile))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// Unlink はリンク中の Grant と旧形式の委任を外します。
func Unlink(dir string) error {
	unlock, err := Lock(dir)
	if err != nil {
		return err
	}
	defer unlock()
	for _, name := range linkedFiles {
		if removeErr := os.Remove(filepath.Join(dir, name)); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			err = errors.Join(err, removeErr)
		}
	}
	return err
}
