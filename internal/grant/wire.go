package grant

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"maps"
	"slices"
	"strings"

	"github.com/tik-choco/tc-sign/internal/didkey"
)

const (
	grantPrefix = "mist-grant/v1\n"
	statePrefix = "mist-state/v1\n"
	minute      = 60_000
	day         = 24 * 60 * minute
)

func fields(o object, required, optional string) bool {
	keys := strings.Fields(required)
	extra := strings.Fields(optional)
	if len(o) < len(keys) || len(o) > len(keys)+len(extra) {
		return false
	}
	for _, key := range keys {
		if _, ok := o[key]; !ok {
			return false
		}
	}
	for key := range o {
		if !slices.Contains(keys, key) && !slices.Contains(extra, key) {
			return false
		}
	}
	return true
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

func natural(v any) bool {
	n, ok := v.(int64)
	return ok && n >= 0
}

func lowerHex(v any, size int) bool {
	s := str(v)
	return len(s) == size && strings.IndexFunc(s, func(r rune) bool {
		return !strings.ContainsRune("0123456789abcdef", r)
	}) == -1
}

func digest(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func signingString(o object, field, prefix string) string {
	payload := maps.Clone(o)
	delete(payload, field)
	return prefix + canonical(payload)
}

func signature(v any) []byte {
	s := str(v)
	data, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(data) != ed25519.SignatureSize || base64.RawURLEncoding.EncodeToString(data) != s {
		return nil
	}
	return data
}

func didKey(v any) ed25519.PublicKey {
	key, err := didkey.ToPublicKey(str(v))
	if err != nil {
		return nil
	}
	return key
}

func sign(key ed25519.PrivateKey, message string) string {
	return base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, []byte(message)))
}

func verify(key ed25519.PublicKey, message string, sig []byte) bool {
	return len(key) == ed25519.PublicKeySize && ed25519.Verify(key, []byte(message), sig)
}
