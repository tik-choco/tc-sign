package timestamp

import (
	"crypto"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"time"
)

const (
	MaxTokenSize    = 64 * 1024
	MaxRootFileSize = 1 << 20
	DefaultTimeout  = 30 * time.Second
	ClockSkew       = 5 * time.Minute

	StatusNone       = "none"
	StatusUnverified = "unverified"
	StatusVerified   = "verified"
)

// Info は検証済みの RFC 3161 タイムスタンプから取り出した公開情報です。
type Info struct {
	GenTime     time.Time
	Accuracy    time.Duration
	HasAccuracy bool
	TSA         string
}

var (
	oidSignedData              = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidContentType             = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidMessageDigest           = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidCTTestInfo              = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4}
	oidSigningCertificate      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 12}
	oidSigningCertificateV2    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 47}
	oidSHA256                  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSHA384                  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidSHA512                  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
	oidRSAEncryption           = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidRSAPSS                  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
	oidMGF1                    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 8}
	oidSHA256WithRSAEncryption = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
	oidSHA384WithRSAEncryption = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 12}
	oidSHA512WithRSAEncryption = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 13}
	oidECPublicKey             = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	oidECDSAWithSHA256         = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	oidECDSAWithSHA384         = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}
	oidECDSAWithSHA512         = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 4}
	oidExtKeyUsage             = asn1.ObjectIdentifier{2, 5, 29, 37}
	oidKPTimeStamping          = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 8}
)

func isNullOrEmpty(raw asn1.RawValue) bool {
	if len(raw.FullBytes) == 0 {
		return true
	}
	return raw.Class == asn1.ClassUniversal && raw.Tag == asn1.TagNull && !raw.IsCompound && len(raw.Bytes) == 0
}

func supportedDigestHash(oid asn1.ObjectIdentifier, params asn1.RawValue) (crypto.Hash, error) {
	if !isNullOrEmpty(params) {
		return 0, errors.New("ハッシュアルゴリズムのパラメータが不正です")
	}
	switch {
	case oid.Equal(oidSHA256):
		return crypto.SHA256, nil
	case oid.Equal(oidSHA384):
		return crypto.SHA384, nil
	case oid.Equal(oidSHA512):
		return crypto.SHA512, nil
	default:
		return 0, errors.New("対応していないハッシュ方式です(SHA-256 / SHA-384 / SHA-512 のみ対応)")
	}
}

// messageImprint は TimeStampReq と TSTInfo に共通する対象ハッシュの構造です。
type messageImprint struct {
	HashAlgorithm pkix.AlgorithmIdentifier
	HashedMessage []byte
}
