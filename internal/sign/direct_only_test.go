package sign

import (
	"crypto/sha256"
	"slices"
	"testing"
	"time"
)

// DirectOnly は委任の添付自体を認めない。委任が無効でも、leaf の直接署名には格下げしない。
func TestVerifyDirectOnly(t *testing.T) {
	root, leaf := documentIdentity(t, 57), documentIdentity(t, 58)
	issue := func(iat time.Time) map[string]any {
		d, err := IssueDelegation(root.PrivateKey, leaf.DID, iat, 24*time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	data := []byte("content")
	digest := sha256.Sum256(data)
	size := int64(len(data))
	rejected := []string{"委任による署名は認めない設定です"}
	for _, tc := range []struct {
		name       string
		sig        []byte
		wantByFlag []string
	}{
		{"直接署名", verificationSignature(t, root, size, digest[:], nil), nil},
		{"有効な委任", verificationSignature(t, leaf, size, digest[:], issue(verifyTestTime.Add(-time.Hour))), rejected},
		{"期限切れの委任", verificationSignature(t, leaf, size, digest[:], issue(verifyTestTime.Add(-90*24*time.Hour))), rejected},
	} {
		t.Run(tc.name, func(t *testing.T) {
			check := func(directOnly bool, want []string) {
				t.Helper()
				result, err := Verify(Input{
					Signature: tc.sig,
					Content:   verificationContent(data, verifyTestName),
					Options:   VerifyOptions{Now: verifyTestTime, DirectOnly: directOnly},
				})
				if err != nil || result.Valid != (len(want) == 0) || !slices.Equal(result.Errors, want) {
					t.Fatalf("DirectOnly=%v の判定が異なります: %+v, %v", directOnly, result, err)
				}
			}
			check(false, []string{})
			if tc.wantByFlag == nil {
				check(true, []string{})
			} else {
				check(true, tc.wantByFlag)
			}
		})
	}
}
