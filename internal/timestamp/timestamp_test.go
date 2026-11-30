package timestamp

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/hex"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/tik-choco/tc-sign/internal/timestamp/timestamptest"
)

const fixtureDigestHex = "9689fe51eb39a4284ddbc38297cebed783b07fdd1d25d1d655d10fc9b0721ad9"

func mustDecodeDigest(t *testing.T, hexStr string) [32]byte {
	t.Helper()
	b, err := hex.DecodeString(hexStr)
	if err != nil || len(b) != 32 {
		t.Fatalf("invalid digest hex: %v", err)
	}
	var out [32]byte
	copy(out[:], b)
	return out
}

func TestRealWorldTokens(t *testing.T) {
	digest := mustDecodeDigest(t, fixtureDigestHex)
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

	validTSAs := []string{"freetsa", "digicert", "globalsign", "sslcom"}
	for _, name := range validTSAs {
		t.Run(name, func(t *testing.T) {
			token, err := os.ReadFile(filepath.Join("testdata", name+".tst"))
			if err != nil {
				t.Fatal(err)
			}
			roots, err := LoadRoots([]string{filepath.Join("testdata", "roots", name+".pem")})
			if err != nil {
				t.Fatal(err)
			}
			info, err := Verify(token, digest, roots, now)
			if err != nil {
				t.Fatalf("%s の検証に失敗しました: %v", name, err)
			}
			if info.GenTime.Year() != 2026 || info.GenTime.Month() != 11 || info.GenTime.Day() != 29 {
				t.Fatalf("%s の genTime が想定外です: %s", name, info.GenTime)
			}
			if info.TSA == "" {
				t.Fatalf("%s の TSA サブジェクトが空です", name)
			}
			t.Logf("%s: verified genTime=%s hasAccuracy=%v accuracy=%s tsa=%q", name, info.GenTime.Format(time.RFC3339Nano), info.HasAccuracy, info.Accuracy, info.TSA)

			// 別の digest ならエラー
			wrongDigest := digest
			wrongDigest[0] ^= 0xff
			if _, err := Verify(token, wrongDigest, roots, now); err == nil {
				t.Fatalf("%s: 別の digest が通りました", name)
			}

			// 別の TSA のルートを渡すとエラー
			other := "digicert"
			if name == "digicert" {
				other = "freetsa"
			}
			otherRoots, err := LoadRoots([]string{filepath.Join("testdata", "roots", other+".pem")})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Verify(token, digest, otherRoots, now); err == nil {
				t.Fatalf("%s: 別の TSA ルート(%s)が通りました", name, other)
			}
		})
	}

	t.Run("apple_sha1_rejected", func(t *testing.T) {
		token, err := os.ReadFile(filepath.Join("testdata", "apple.tst"))
		if err != nil {
			t.Fatal(err)
		}
		roots, err := LoadRoots([]string{filepath.Join("testdata", "roots", "apple-in-token.pem")})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Verify(token, digest, roots, now); err == nil {
			t.Fatal("apple.tst (SHA-1) が通りました")
		} else {
			t.Logf("apple: rejected as expected: %v", err)
		}
	})
}

func TestVerifyChecksAndAlgorithms(t *testing.T) {
	digest := sha256.Sum256([]byte("test-signature-canonical"))
	genTime := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	now := time.Date(2026, 6, 1, 12, 1, 0, 0, time.UTC)

	rsaTSA, err := timestamptest.NewTSA(timestamptest.TSAOptions{KeyType: timestamptest.KeyRSA2048})
	if err != nil {
		t.Fatal(err)
	}

	t.Run("valid_rsa2048_ess_v2_and_v1_and_ski", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			opts timestamptest.IssueOptions
		}{
			{"v2", timestamptest.IssueOptions{GenTime: genTime, ESSMode: timestamptest.ESSV2, ESSIncludeIssuerSerial: true, HasAccuracy: true, Accuracy: 1500 * time.Millisecond}},
			{"v1", timestamptest.IssueOptions{GenTime: genTime, ESSMode: timestamptest.ESSV1, ESSIncludeIssuerSerial: true}},
			{"ski_sid", timestamptest.IssueOptions{GenTime: genTime, UseSKISID: true}},
			{"rsa_pss", timestamptest.IssueOptions{GenTime: genTime, UseRSAPSS: true}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tok, err := rsaTSA.Issue(digest, tc.opts)
				if err != nil {
					t.Fatal(err)
				}
				info, err := Verify(tok, digest, rsaTSA.Roots, now)
				if err != nil {
					t.Fatalf("検証失敗: %v", err)
				}
				if !info.GenTime.Equal(genTime) {
					t.Fatalf("genTime=%v want %v", info.GenTime, genTime)
				}
				if tc.opts.HasAccuracy && (!info.HasAccuracy || info.Accuracy != tc.opts.Accuracy) {
					t.Fatalf("accuracy=(%v,%v) want (true,%v)", info.HasAccuracy, info.Accuracy, tc.opts.Accuracy)
				}
			})
		}
	})

	t.Run("valid_ecdsa_p256_and_ecPublicKey", func(t *testing.T) {
		ecTSA, err := timestamptest.NewTSA(timestamptest.TSAOptions{KeyType: timestamptest.KeyECDSAP256})
		if err != nil {
			t.Fatal(err)
		}
		for _, useECPubOID := range []bool{false, true} {
			tok, err := ecTSA.Issue(digest, timestamptest.IssueOptions{GenTime: genTime, UseECPublicKeySigOID: useECPubOID})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Verify(tok, digest, ecTSA.Roots, now); err != nil {
				t.Fatalf("ECDSA (ecPublicKey=%v) 失敗: %v", useECPubOID, err)
			}
		}
	})

	// 検査 1: ハッシュ・messageDigest・contentType
	t.Run("check1_imprint_and_attrs", func(t *testing.T) {
		wrongDigest := make([]byte, 32)
		copy(wrongDigest, digest[:])
		wrongDigest[0] ^= 1

		cases := []struct {
			name string
			opts timestamptest.IssueOptions
		}{
			{"wrong_imprint_digest", timestamptest.IssueOptions{GenTime: genTime, OverrideImprintDigest: wrongDigest}},
			{"sha1_imprint", timestamptest.IssueOptions{GenTime: genTime, ImprintHashOID: timestamptest.OIDSHA1, OverrideImprintDigest: make([]byte, 20)}},
			{"tampered_message_digest", timestamptest.IssueOptions{GenTime: genTime, TamperMessageDigest: true}},
			{"missing_content_type", timestamptest.IssueOptions{GenTime: genTime, OmitContentType: true}},
			{"wrong_content_type", timestamptest.IssueOptions{GenTime: genTime, WrongContentType: true}},
			{"tampered_signature", timestamptest.IssueOptions{GenTime: genTime, TamperSignature: true}},
			{"omit_signed_attrs", timestamptest.IssueOptions{GenTime: genTime, OmitSignedAttrs: true}},
			{"duplicate_signer_info", timestamptest.IssueOptions{GenTime: genTime, DuplicateSignerInfo: true}},
			{"pss_wrong_mgf1", timestamptest.IssueOptions{GenTime: genTime, UseRSAPSS: true, PSSWrongMGF1Hash: true}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				tok, err := rsaTSA.Issue(digest, tc.opts)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := Verify(tok, digest, rsaTSA.Roots, now); err == nil {
					t.Fatalf("%s が拒否されませんでした", tc.name)
				}
			})
		}
	})

	// 検査 2: 拡張鍵用途
	t.Run("check2_eku", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			mode timestamptest.EKUMode
		}{
			{"missing", timestamptest.EKUMissing},
			{"non_critical", timestamptest.EKUNonCritical},
			{"extra_usage", timestamptest.EKUExtraUsage},
			{"duplicate_timestamping", timestamptest.EKUDuplicate},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tsa, err := timestamptest.NewTSA(timestamptest.TSAOptions{KeyType: timestamptest.KeyECDSAP256, EKUMode: tc.mode})
				if err != nil {
					t.Fatal(err)
				}
				tok, err := tsa.Issue(digest, timestamptest.IssueOptions{GenTime: genTime})
				if err != nil {
					t.Fatal(err)
				}
				_, err = Verify(tok, digest, tsa.Roots, now)
				if err == nil {
					t.Fatalf("EKU(%s) が拒否されませんでした", tc.name)
				}
				// 別の検査で偶然拒否されたのではなく、検査 2 で拒否されたこと
				if !strings.Contains(err.Error(), "拡張鍵用途") {
					t.Fatalf("EKU(%s) が検査 2 以外の理由で拒否されました: %v", tc.name, err)
				}
				// roots == nil でも検査 2 は実行されること
				if _, err := Verify(tok, digest, nil, now); err == nil {
					t.Fatalf("roots==nil で EKU(%s) が拒否されませんでした", tc.name)
				}
			})
		}
	})

	// 検査 3: チェーン・ESS
	t.Run("check3_chain_and_ess", func(t *testing.T) {
		otherTSA, err := timestamptest.NewTSA(timestamptest.TSAOptions{KeyType: timestamptest.KeyECDSAP256})
		if err != nil {
			t.Fatal(err)
		}
		tok, err := rsaTSA.Issue(digest, timestamptest.IssueOptions{GenTime: genTime})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Verify(tok, digest, otherTSA.Roots, now); err == nil {
			t.Fatal("信頼していないルートのトークンが通りました")
		}
		// トークン内に自己完結した偽の CA チェーンが含まれていても、roots に含まれなければ拒否されること
		selfContained := timestamptest.NewSelfContainedToken(t, digest, genTime)
		if _, err := Verify(selfContained, digest, rsaTSA.Roots, now); err == nil {
			t.Fatal("トークン内で自己完結した偽の TSA が通りました")
		}
		// roots == nil ならチェーン検証をスキップして通る
		if _, err := Verify(tok, digest, nil, now); err != nil {
			t.Fatalf("roots==nil で通るべきトークンが失敗: %v", err)
		}

		// ESS なし・別証明書・issuerSerial 不一致
		for _, tc := range []struct {
			name string
			opts timestamptest.IssueOptions
		}{
			{"ess_none", timestamptest.IssueOptions{GenTime: genTime, ESSMode: timestamptest.ESSNone}},
			{"ess_wrong_cert", timestamptest.IssueOptions{GenTime: genTime, ESSMode: timestamptest.ESSWrongCert}},
			{"ess_wrong_issuer_serial", timestamptest.IssueOptions{GenTime: genTime, ESSMode: timestamptest.ESSV2, ESSIncludeIssuerSerial: true, ESSWrongIssuerSerial: true}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tok, err := rsaTSA.Issue(digest, tc.opts)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := Verify(tok, digest, rsaTSA.Roots, now); err == nil {
					t.Fatalf("%s が拒否されませんでした", tc.name)
				}
				if _, err := Verify(tok, digest, nil, now); err == nil {
					t.Fatalf("roots==nil で %s が拒否されませんでした", tc.name)
				}
			})
		}
	})

	// 検査 4: 発行時刻での有効性
	t.Run("check4_validity_at_gentime", func(t *testing.T) {
		tsa, err := timestamptest.NewTSA(timestamptest.TSAOptions{
			KeyType:   timestamptest.KeyECDSAP256,
			NotBefore: time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC),
			NotAfter:  time.Date(2025, 12, 31, 0, 0, 0, 0, time.UTC),
		})
		if err != nil {
			t.Fatal(err)
		}
		// 証明書の期限切れ後の検証でも、期限内の genTime なら有効
		inRangeGenTime := time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC)
		afterExpiryNow := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
		tok, err := tsa.Issue(digest, timestamptest.IssueOptions{GenTime: inRangeGenTime})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Verify(tok, digest, tsa.Roots, afterExpiryNow); err != nil {
			t.Fatalf("期限切れ後でも genTime が期限内なら有効であるべき: %v", err)
		}

		// genTime が有効期間外なら、現在時刻が期間内でも無効
		outOfRangeGenTime := time.Date(2024, 12, 31, 23, 59, 59, 0, time.UTC)
		inRangeNow := time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC)
		tokOut, err := tsa.Issue(digest, timestamptest.IssueOptions{GenTime: outOfRangeGenTime})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Verify(tokOut, digest, tsa.Roots, inRangeNow); err == nil {
			t.Fatal("genTime が証明書有効期間外なのに通りました")
		}
	})

	// 対応外の方式: SHA-1, RSA 1024, Ed25519
	t.Run("unsupported_algorithms", func(t *testing.T) {
		tokSHA1, err := rsaTSA.Issue(digest, timestamptest.IssueOptions{GenTime: genTime, DigestOID: timestamptest.OIDSHA1})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Verify(tokSHA1, digest, rsaTSA.Roots, now); err == nil {
			t.Fatal("SHA-1 signerInfo が通りました")
		}

		tsa1024, err := timestamptest.NewTSA(timestamptest.TSAOptions{KeyType: timestamptest.KeyRSA1024})
		if err != nil {
			t.Fatal(err)
		}
		tok1024, err := tsa1024.Issue(digest, timestamptest.IssueOptions{GenTime: genTime})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Verify(tok1024, digest, tsa1024.Roots, now); err == nil {
			t.Fatal("RSA 1024 bit が通りました")
		}

		tsaEd, err := timestamptest.NewTSA(timestamptest.TSAOptions{KeyType: timestamptest.KeyEd25519})
		if err != nil {
			t.Fatal(err)
		}
		tokEd, err := tsaEd.Issue(digest, timestamptest.IssueOptions{GenTime: genTime})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Verify(tokEd, digest, tsaEd.Roots, now); err == nil {
			t.Fatal("Ed25519 TSA が通りました")
		}
	})

	// 検査 6: genTime <= now + 5 分
	t.Run("check6_future_gentime", func(t *testing.T) {
		exact := now.Add(5 * time.Minute)
		tokExact, err := rsaTSA.Issue(digest, timestamptest.IssueOptions{GenTime: exact})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Verify(tokExact, digest, rsaTSA.Roots, now); err != nil {
			t.Fatalf("now + 5m ちょうどが拒否されました: %v", err)
		}

		tooFuture := now.Add(5*time.Minute + time.Millisecond)
		tokFuture, err := rsaTSA.Issue(digest, timestamptest.IssueOptions{GenTime: tooFuture})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Verify(tokFuture, digest, rsaTSA.Roots, now); err == nil {
			t.Fatal("now + 5m + 1ms が通りました")
		}
	})

	// 構造・サイズ・余りのバイト・genTime 形式
	t.Run("structure_and_limits", func(t *testing.T) {
		tok, err := rsaTSA.Issue(digest, timestamptest.IssueOptions{GenTime: genTime})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Verify(append(append([]byte(nil), tok...), 0x00), digest, rsaTSA.Roots, now); err == nil {
			t.Fatal("余りのバイトがあるトークンが通りました")
		}
		oversized := make([]byte, MaxTokenSize+1)
		copy(oversized, tok)
		if _, err := Verify(oversized, digest, rsaTSA.Roots, now); err == nil {
			t.Fatal("64 KiB 超のトークンが通りました")
		}
		if _, err := Verify(nil, digest, rsaTSA.Roots, now); err == nil {
			t.Fatal("空のトークンが通りました")
		}
		tokUTC, err := rsaTSA.Issue(digest, timestamptest.IssueOptions{GenTime: genTime, UseUTCTimeGenTime: true})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Verify(tokUTC, digest, rsaTSA.Roots, now); err == nil {
			t.Fatal("UTCTime の genTime が通りました")
		}
		tokOffset, err := rsaTSA.Issue(digest, timestamptest.IssueOptions{NonZGenTime: "20260601120000+0900"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Verify(tokOffset, digest, rsaTSA.Roots, now); err == nil {
			t.Fatal("Z なしの genTime が通りました")
		}
	})
}

func TestSignedAttrsForVerifyPreservesOrder(t *testing.T) {
	digest := sha256.Sum256([]byte("non-der-signed-attrs"))
	genTime := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	now := time.Date(2026, 6, 1, 12, 1, 0, 0, time.UTC)

	tsa, err := timestamptest.NewTSA(timestamptest.TSAOptions{KeyType: timestamptest.KeyRSA2048})
	if err != nil {
		t.Fatal(err)
	}
	tok, err := tsa.Issue(digest, timestamptest.IssueOptions{
		GenTime:         genTime,
		NonDERAttrOrder: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// DER 順でない署名属性のトークンが検証に通ること
	if _, err := Verify(tok, digest, tsa.Roots, now); err != nil {
		t.Fatalf("DER 順でない署名属性のトークンが失敗: %v", err)
	}

	// 生の signedAttrs を取り出し、signedAttrsForVerify の結果と並べ替えた結果を比較する
	sd, err := parseContentInfoSignedData(tok)
	if err != nil {
		t.Fatal(err)
	}
	si, err := parseSignerInfo(sd.SignerInfos[0].FullBytes)
	if err != nil {
		t.Fatal(err)
	}
	got, err := signedAttrsForVerify(si.SignedAttrsRaw)
	if err != nil {
		t.Fatal(err)
	}
	if got[0] != 0x31 || !bytes.Equal(got[1:], si.SignedAttrsRaw[1:]) {
		t.Fatal("signedAttrsForVerify は先頭 1 byte だけを 0x31 に書き換える必要があります")
	}

	// 要素を DER の昇順に並べ替えると、元のバイト列と異なり署名検証が失敗すること
	var elems [][]byte
	b := si.SignedAttrsBody
	for len(b) > 0 {
		var rv asn1.RawValue
		b, err = asn1.Unmarshal(b, &rv)
		if err != nil {
			t.Fatal(err)
		}
		elems = append(elems, rv.FullBytes)
	}
	sort.Slice(elems, func(i, j int) bool { return bytes.Compare(elems[i], elems[j]) < 0 })
	var sortedBody bytes.Buffer
	for _, e := range elems {
		sortedBody.Write(e)
	}
	var sortedSet bytes.Buffer
	sortedSet.WriteByte(0x31)
	if sortedBody.Len() < 0x80 {
		sortedSet.WriteByte(byte(sortedBody.Len()))
	} else {
		var lenBytes []byte
		for v := sortedBody.Len(); v > 0; v >>= 8 {
			lenBytes = append([]byte{byte(v & 0xff)}, lenBytes...)
		}
		sortedSet.WriteByte(0x80 | byte(len(lenBytes)))
		sortedSet.Write(lenBytes)
	}
	sortedSet.Write(sortedBody.Bytes())

	if bytes.Equal(got, sortedSet.Bytes()) {
		t.Fatal("テストトークンの署名属性が既に DER 順になっていました")
	}
	sum := sha256.Sum256(sortedSet.Bytes())
	if err := rsa.VerifyPKCS1v15(tsa.TSACert.PublicKey.(*rsa.PublicKey), crypto.SHA256, sum[:], si.Signature); err == nil {
		t.Fatal("並べ替えた署名属性で署名が通ってしまいました")
	}

	// signedAttrsForVerify の異常系
	if _, err := signedAttrsForVerify([]byte{0x31, 0x00}); err == nil {
		t.Fatal("0xA0 以外を受理しました")
	}
	if _, err := signedAttrsForVerify(append(append([]byte(nil), si.SignedAttrsRaw...), 0x00)); err == nil {
		t.Fatal("余りのバイトがある signedAttrs を受理しました")
	}
}

func TestRequest(t *testing.T) {
	digest := sha256.Sum256([]byte("request-test"))
	genTime := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	now := time.Date(2026, 6, 1, 12, 1, 0, 0, time.UTC)

	tsa, err := timestamptest.NewTSA(timestamptest.TSAOptions{KeyType: timestamptest.KeyECDSAP256})
	if err != nil {
		t.Fatal(err)
	}

	t.Run("success", func(t *testing.T) {
		srv := httptest.NewServer(tsa.Handler(func() time.Time { return genTime }))
		defer srv.Close()

		token, err := Request(context.Background(), srv.Client(), srv.URL, digest)
		if err != nil {
			t.Fatalf("Request 失敗: %v", err)
		}
		info, err := Verify(token, digest, tsa.Roots, now)
		if err != nil {
			t.Fatalf("Verify 失敗: %v", err)
		}
		if !info.GenTime.Equal(genTime) {
			t.Fatalf("genTime=%v want %v", info.GenTime, genTime)
		}
	})

	t.Run("rejection_with_failinfo", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(timestamptest.WrapRejectionResponse(2, "bad request", 2))
		}))
		defer srv.Close()

		_, err := Request(context.Background(), srv.Client(), srv.URL, digest)
		if err == nil || !strings.Contains(err.Error(), "badRequest") {
			t.Fatalf("failInfo を含むエラーが期待されます: %v", err)
		}
	})

	t.Run("nonce_mismatch", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tok, err := tsa.Issue(digest, timestamptest.IssueOptions{
				GenTime: genTime,
				Nonce:   big.NewInt(12345),
			})
			if err != nil {
				t.Error(err)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(timestamptest.WrapResponse(tok))
		}))
		defer srv.Close()

		if _, err := Request(context.Background(), srv.Client(), srv.URL, digest); err == nil || !strings.Contains(err.Error(), "nonce") {
			t.Fatalf("nonce 不一致が検出されませんでした: %v", err)
		}
	})

	t.Run("redirect_rejected", func(t *testing.T) {
		target := httptest.NewServer(tsa.Handler(func() time.Time { return genTime }))
		defer target.Close()
		redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL, http.StatusFound)
		}))
		defer redirect.Close()

		if _, err := Request(context.Background(), redirect.Client(), redirect.URL, digest); err == nil {
			t.Fatal("リダイレクトを追ってしまいました")
		}
	})

	t.Run("oversized_response", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(bytes.Repeat([]byte{0x30}, MaxTokenSize+1))
		}))
		defer srv.Close()

		if _, err := Request(context.Background(), srv.Client(), srv.URL, digest); err == nil {
			t.Fatal("64 KiB 超の応答を受理しました")
		}
	})

	t.Run("non_2xx", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
		}))
		defer srv.Close()

		if _, err := Request(context.Background(), srv.Client(), srv.URL, digest); err == nil {
			t.Fatal("503 を受理しました")
		}
	})

	t.Run("invalid_scheme", func(t *testing.T) {
		for _, u := range []string{"ftp://example.com/tsr", "file:///tmp/tsr", "not-a-url"} {
			if _, err := Request(context.Background(), nil, u, digest); err == nil {
				t.Fatalf("不正 URL %q を受理しました", u)
			}
		}
	})
}

func TestLoadRoots(t *testing.T) {
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.pem")
	if err := os.WriteFile(empty, []byte("not a cert\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRoots([]string{empty}); err == nil {
		t.Fatal("証明書なしのファイルを受理しました")
	}
	if _, err := LoadRoots(nil); err == nil {
		t.Fatal("空のパス一覧を受理しました")
	}
	oversized := filepath.Join(dir, "oversized.pem")
	if err := os.WriteFile(oversized, bytes.Repeat([]byte("A"), MaxRootFileSize+1), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRoots([]string{oversized}); err == nil {
		t.Fatal("1 MiB 超のルートファイルを受理しました")
	}
}
