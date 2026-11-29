package keystore

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"unicode/utf8"

	"github.com/tik-choco/tc-sign/internal/didkey"
	"github.com/tik-choco/tc-sign/internal/jsoninput"
)

type EncryptedPayload struct {
	Version    int    `json:"version"`
	Algorithm  string `json:"algorithm"`
	KDF        string `json:"kdf"`
	Iterations int    `json:"iterations"`
	Salt       string `json:"salt"`
	IV         string `json:"iv"`
	CipherText string `json:"cipherText"`
}

func EncryptEnvelope(plain, passphrase []byte) (EncryptedPayload, error) {
	var p EncryptedPayload
	if len(passphrase) == 0 {
		return p, errors.New("パスフレーズが必要です")
	}
	salt, iv := make([]byte, 16), make([]byte, 12)
	if _, err := rand.Read(salt); err != nil {
		return p, err
	}
	if _, err := rand.Read(iv); err != nil {
		return p, err
	}
	key, err := pbkdf2.Key(sha256.New, string(passphrase), salt, 210000, 32)
	if err != nil {
		return p, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return p, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return p, err
	}
	encrypted := gcm.Seal(nil, iv, plain, nil)
	return EncryptedPayload{1, "AES-GCM", "PBKDF2-SHA256", 210000, base64.StdEncoding.EncodeToString(salt), base64.StdEncoding.EncodeToString(iv), base64.StdEncoding.EncodeToString(encrypted)}, nil
}

func DecryptEnvelope(p EncryptedPayload, passphrase []byte) ([]byte, error) {
	if len(passphrase) == 0 {
		return nil, errors.New("パスフレーズが必要です")
	}
	if p.Version != 1 || p.Algorithm != "AES-GCM" || p.KDF != "PBKDF2-SHA256" {
		return nil, errors.New("対応していない暗号化形式です")
	}
	if p.Iterations < 100000 || p.Iterations > 1000000 {
		return nil, errors.New("暗号化の反復回数が範囲外です")
	}
	salt, err := base64.StdEncoding.DecodeString(p.Salt)
	if err != nil || len(salt) != 16 {
		return nil, errors.New("暗号化の salt が不正です")
	}
	iv, err := base64.StdEncoding.DecodeString(p.IV)
	if err != nil || len(iv) != 12 {
		return nil, errors.New("暗号化の iv が不正です")
	}
	encrypted, err := base64.StdEncoding.DecodeString(p.CipherText)
	if err != nil || len(encrypted) < 16 {
		return nil, errors.New("暗号文が不正です")
	}
	key, err := pbkdf2.Key(sha256.New, string(passphrase), salt, p.Iterations, 32)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, iv, encrypted, nil)
	if err != nil {
		return nil, errors.New("復号できません（パスフレーズ、形式、破損を確認してください）")
	}
	if len(plain) > jsoninput.MaxKeySize {
		clear(plain)
		return nil, errors.New("復号した鍵文書は 64 KiB 以下にしてください")
	}
	return plain, nil
}

func Export(id didkey.Identity, passphrase []byte) ([]byte, error) {
	if utf8.RuneCount(passphrase) < 8 {
		return nil, errors.New("書き出し用パスフレーズは8文字以上にしてください")
	}
	plain, err := MarshalIdentity(id)
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	p, err := EncryptEnvelope(plain, passphrase)
	if err != nil {
		return nil, err
	}
	data, err := json.MarshalIndent(p, "", "  ")
	return append(data, '\n'), err
}
