package sign

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"

	"github.com/tik-choco/tc-sign/internal/didkey"
	"github.com/tik-choco/tc-sign/internal/stablejson"
)

func signingPayload(wire map[string]any) ([]byte, error) {
	fields := make(map[string]any, len(wire))
	for key, value := range wire {
		if key != "signature" {
			fields[key] = value
		}
	}
	return stablejson.Marshal(fields)
}

// SigningPayload は wire の署名対象になる正規化済みのバイト列を返します。
func SigningPayload(wire map[string]any) ([]byte, error) { return signingPayload(wire) }

func Wire(wire map[string]any, key ed25519.PrivateKey) error {
	if len(key) != ed25519.PrivateKeySize {
		return errors.New("署名鍵の長さが正しくありません")
	}
	if wire["fromId"] != didkey.FromPublicKey(key.Public().(ed25519.PublicKey)) {
		return errors.New("fromId と署名鍵が一致しません")
	}
	payload, err := signingPayload(wire)
	if err != nil {
		return err
	}
	wire["signature"] = base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, payload))
	return nil
}

func verifyWire(wire map[string]any) error {
	did, ok := wire["fromId"].(string)
	if !ok {
		return errors.New("fromId がありません")
	}
	public, err := didkey.ToPublicKey(did)
	if err != nil {
		return err
	}
	encoded, ok := wire["signature"].(string)
	if !ok || len(encoded) != 86 {
		return errors.New("署名の長さが正しくありません")
	}
	signature, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return errors.New("署名の形式が正しくありません")
	}
	payload, err := signingPayload(wire)
	if err != nil {
		return err
	}
	if !ed25519.Verify(public, payload, signature) {
		return errors.New("署名が一致しません")
	}
	return nil
}
