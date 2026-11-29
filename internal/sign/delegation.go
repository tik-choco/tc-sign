package sign

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/tik-choco/tc-sign/internal/didkey"
	"github.com/tik-choco/tc-sign/internal/stablejson"
)

func FormatTime(value time.Time) string { return value.UTC().Format("2006-01-02T15:04:05.000Z") }

func delegationPayload(d map[string]any) ([]byte, error) {
	return stablejson.Marshal(map[string]any{"v": d["v"], "root": d["root"], "leaf": d["leaf"], "iat": d["iat"], "exp": d["exp"]})
}

func IssueDelegation(key ed25519.PrivateKey, leaf string, now time.Time, ttl time.Duration) (map[string]any, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("署名鍵の長さが正しくありません")
	}
	root := didkey.FromPublicKey(key.Public().(ed25519.PublicKey))
	if _, err := didkey.ToPublicKey(leaf); err != nil {
		return nil, err
	}
	if root == leaf {
		return nil, errors.New("自分自身への委任はできません")
	}
	if ttl <= 0 || ttl > 400*24*time.Hour {
		return nil, errors.New("委任の期間は 0 日を超え 400 日以内にしてください")
	}
	d := map[string]any{"v": float64(1), "root": root, "leaf": leaf, "iat": FormatTime(now), "exp": FormatTime(now.Add(ttl))}
	payload, err := delegationPayload(d)
	if err != nil {
		return nil, err
	}
	d["sig"] = base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, payload))
	return d, nil
}

func VerifyDelegation(value any, now time.Time, expectedLeaf string) error {
	invalid := errors.New("委任が無効です")
	d, ok := value.(map[string]any)
	if !ok {
		return invalid
	}
	version, err := stablejson.Marshal(d["v"])
	if err != nil || string(version) != "1" {
		return invalid
	}
	fields := make(map[string]string, 5)
	for _, field := range []string{"root", "leaf", "iat", "exp", "sig"} {
		text, ok := d[field].(string)
		if !ok {
			return invalid
		}
		fields[field] = text
	}
	root, err := didkey.ToPublicKey(fields["root"])
	if err != nil {
		return invalid
	}
	if _, err := didkey.ToPublicKey(fields["leaf"]); err != nil {
		return invalid
	}
	if fields["root"] == fields["leaf"] {
		return invalid
	}
	iat, err := time.Parse(time.RFC3339Nano, fields["iat"])
	if err != nil {
		return invalid
	}
	exp, err := time.Parse(time.RFC3339Nano, fields["exp"])
	if err != nil || !iat.Before(exp) || exp.Sub(iat) > 400*24*time.Hour {
		return invalid
	}
	if now.Before(iat.Add(-5*time.Minute)) || now.After(exp.Add(5*time.Minute)) {
		return invalid
	}
	if len(fields["sig"]) != 86 {
		return invalid
	}
	signature, err := base64.RawURLEncoding.Strict().DecodeString(fields["sig"])
	if err != nil || len(signature) != ed25519.SignatureSize {
		return invalid
	}
	payload, err := delegationPayload(d)
	if err != nil || !ed25519.Verify(root, payload, signature) {
		return invalid
	}
	if expectedLeaf != "" && fields["leaf"] != expectedLeaf {
		return invalid
	}
	return nil
}

func ParseTTL(value string) (time.Duration, error) {
	invalid := errors.New("委任の期間は 1〜365 日の整数と s/m/h/d 接尾辞で指定してください")
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return 0, invalid
	}
	unit := 24 * time.Hour
	switch value[len(value)-1] {
	case 's':
		unit = time.Second
		value = value[:len(value)-1]
	case 'm':
		unit = time.Minute
		value = value[:len(value)-1]
	case 'h':
		unit = time.Hour
		value = value[:len(value)-1]
	case 'd':
		value = value[:len(value)-1]
	}
	if value == "" {
		return 0, invalid
	}
	value = strings.TrimPrefix(value, "+")
	if value == "" {
		return 0, invalid
	}
	for _, c := range value {
		if c < '0' || c > '9' {
			return 0, invalid
		}
	}
	count, err := strconv.ParseUint(value, 10, 64)
	if err != nil || count > uint64(365*24*time.Hour/unit) {
		return 0, invalid
	}
	ttl := time.Duration(count) * unit
	if ttl < 24*time.Hour {
		return 0, invalid
	}
	return ttl, nil
}

// 委任は仕様の 6 フィールドだけを保存する。未知のフィールドは署名対象外なので持ち越さない。
func DelegationFields(d map[string]any) map[string]any {
	fields := make(map[string]any, 6)
	for _, key := range []string{"v", "root", "leaf", "iat", "exp", "sig"} {
		if value, ok := d[key]; ok {
			fields[key] = value
		}
	}
	return fields
}
