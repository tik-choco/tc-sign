package timestamp

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha1"
	_ "crypto/sha256"
	_ "crypto/sha512"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math"
	"math/big"
	"strconv"
	"time"
)

type parsedTSTInfo struct {
	Version        int
	Policy         asn1.ObjectIdentifier
	MessageImprint messageImprint
	SerialNumber   *big.Int
	GenTime        time.Time
	Accuracy       time.Duration
	HasAccuracy    bool
	Nonce          *big.Int
}

type parsedSignedData struct {
	EContent    []byte
	Certs       []*x509.Certificate
	SignerInfos []asn1.RawValue
}

type parsedSignerInfo struct {
	Version            int
	IssuerRaw          []byte
	SerialNumber       *big.Int
	SubjectKeyID       []byte
	UseSKI             bool
	DigestAlgorithm    pkix.AlgorithmIdentifier
	SignedAttrsRaw     []byte
	SignedAttrsBody    []byte
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          []byte
}

type parsedAttribute struct {
	Type   asn1.ObjectIdentifier
	Values []asn1.RawValue
}

type issuerAndSerialNumber struct {
	Issuer       asn1.RawValue
	SerialNumber *big.Int
}

// signedAttrsForVerify は [0] IMPLICIT SignedAttributes の生のバイト列の先頭 1 byte だけを
// SET OF (0x31) に置き換えます(要素の並べ替えや符号化し直しは行いません)。
func signedAttrsForVerify(raw []byte) ([]byte, error) {
	if len(raw) < 2 || raw[0] != 0xA0 {
		return nil, errors.New("署名属性のタグが [0] IMPLICIT ではありません")
	}
	var rv asn1.RawValue
	rest, err := asn1.Unmarshal(raw, &rv)
	if err != nil || len(rest) != 0 {
		return nil, errors.New("署名属性の ASN.1 構造が不正です")
	}
	if rv.Class != asn1.ClassContextSpecific || rv.Tag != 0 || !rv.IsCompound {
		return nil, errors.New("署名属性のタグが [0] IMPLICIT ではありません")
	}
	out := make([]byte, len(raw))
	copy(out, raw)
	out[0] = 0x31
	return out, nil
}

// Verify は RFC 3161 TimeStampToken (ContentInfo の DER) を検証します。
// roots が nil の場合はチェーンと発行時刻での有効期間の検証(検査 3 のチェーンと検査 4)のみを省略します。
func Verify(token []byte, digest [32]byte, roots *x509.CertPool, now time.Time) (Info, error) {
	if len(token) == 0 {
		return Info{}, errors.New("時刻証明が空です")
	}
	if len(token) > MaxTokenSize {
		return Info{}, errors.New("時刻証明が 64 KiB を超えています")
	}

	sd, err := parseContentInfoSignedData(token)
	if err != nil {
		return Info{}, err
	}
	if len(sd.SignerInfos) != 1 {
		return Info{}, errors.New("時刻証明の signerInfo は 1 個だけである必要があります")
	}

	tst, err := parseTSTInfo(sd.EContent)
	if err != nil {
		return Info{}, err
	}

	// 検査 1: messageImprint (SHA-256 のみ、定数時間比較)
	if !tst.MessageImprint.HashAlgorithm.Algorithm.Equal(oidSHA256) || !isNullOrEmpty(tst.MessageImprint.HashAlgorithm.Parameters) {
		return Info{}, errors.New("時刻証明の messageImprint のハッシュ方式が SHA-256 ではありません")
	}
	if len(tst.MessageImprint.HashedMessage) != len(digest) || subtle.ConstantTimeCompare(tst.MessageImprint.HashedMessage, digest[:]) != 1 {
		return Info{}, errors.New("時刻証明のハッシュが対象ハッシュと一致しません")
	}

	si, err := parseSignerInfo(sd.SignerInfos[0].FullBytes)
	if err != nil {
		return Info{}, err
	}

	digestHash, err := supportedDigestHash(si.DigestAlgorithm.Algorithm, si.DigestAlgorithm.Parameters)
	if err != nil {
		return Info{}, fmt.Errorf("signerInfo の digestAlgorithm が不正です: %w", err)
	}

	attrs, err := parseSignedAttrs(si.SignedAttrsBody)
	if err != nil {
		return Info{}, err
	}

	var (
		hasContentType   bool
		hasMessageDigest bool
		essV1Raw         []byte
		essV2Raw         []byte
	)
	for _, attr := range attrs {
		switch {
		case attr.Type.Equal(oidContentType):
			if hasContentType || len(attr.Values) != 1 {
				return Info{}, errors.New("署名属性の contentType が重複または不正です")
			}
			var ct asn1.ObjectIdentifier
			rest, err := asn1.Unmarshal(attr.Values[0].FullBytes, &ct)
			if err != nil || len(rest) != 0 || !ct.Equal(oidCTTestInfo) {
				return Info{}, errors.New("署名属性の contentType が id-ct-TSTInfo ではありません")
			}
			hasContentType = true

		case attr.Type.Equal(oidMessageDigest):
			if hasMessageDigest || len(attr.Values) != 1 {
				return Info{}, errors.New("署名属性の messageDigest が重複または不正です")
			}
			var md []byte
			rest, err := asn1.Unmarshal(attr.Values[0].FullBytes, &md)
			if err != nil || len(rest) != 0 {
				return Info{}, errors.New("署名属性の messageDigest を解析できません")
			}
			h := digestHash.New()
			h.Write(sd.EContent)
			expected := h.Sum(nil)
			if len(md) != len(expected) || subtle.ConstantTimeCompare(md, expected) != 1 {
				return Info{}, errors.New("署名属性の messageDigest が TSTInfo と一致しません")
			}
			hasMessageDigest = true

		case attr.Type.Equal(oidSigningCertificate):
			if len(essV1Raw) > 0 || len(attr.Values) != 1 {
				return Info{}, errors.New("signingCertificate 属性が重複または不正です")
			}
			essV1Raw = attr.Values[0].FullBytes

		case attr.Type.Equal(oidSigningCertificateV2):
			if len(essV2Raw) > 0 || len(attr.Values) != 1 {
				return Info{}, errors.New("signingCertificateV2 属性が重複または不正です")
			}
			essV2Raw = attr.Values[0].FullBytes
		}
	}
	if !hasContentType {
		return Info{}, errors.New("署名属性に contentType がありません")
	}
	if !hasMessageDigest {
		return Info{}, errors.New("署名属性に messageDigest がありません")
	}
	if len(essV1Raw) == 0 && len(essV2Raw) == 0 {
		return Info{}, errors.New("署名属性に ESS signingCertificate / signingCertificateV2 がありません")
	}

	// 検査 3 (署名者の証明書の選択と ESS ハッシュ照合)
	signerCert, err := selectSignerCert(sd.Certs, si)
	if err != nil {
		return Info{}, err
	}
	if len(essV1Raw) > 0 {
		if err := verifyESSV1(essV1Raw, signerCert); err != nil {
			return Info{}, err
		}
	}
	if len(essV2Raw) > 0 {
		if err := verifyESSV2(essV2Raw, signerCert); err != nil {
			return Info{}, err
		}
	}

	// 検査 2: 拡張鍵用途 (2.5.29.37) が critical かつ id-kp-timeStamping の 1 個だけ
	if err := verifyTimeStampingEKU(signerCert); err != nil {
		return Info{}, err
	}

	// 検査 5: 署名属性の署名検証
	toVerify, err := signedAttrsForVerify(si.SignedAttrsRaw)
	if err != nil {
		return Info{}, err
	}
	if err := verifyCMSSignature(signerCert.PublicKey, digestHash, si.SignatureAlgorithm, toVerify, si.Signature); err != nil {
		return Info{}, err
	}

	// 検査 6: genTime <= now + 5 分
	if tst.GenTime.After(now.Add(ClockSkew)) {
		return Info{}, errors.New("時刻証明の発行時刻が現在時刻より 5 分を超えて未来です")
	}

	// 検査 3 (チェーン) および検査 4 (発行時刻での有効性)
	if roots != nil {
		intermediates := x509.NewCertPool()
		for _, cert := range sd.Certs {
			if !bytes.Equal(cert.Raw, signerCert.Raw) {
				intermediates.AddCert(cert)
			}
		}
		verifyOpts := x509.VerifyOptions{
			Roots:         roots,
			Intermediates: intermediates,
			CurrentTime:   tst.GenTime,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
		}
		if _, err := signerCert.Verify(verifyOpts); err != nil {
			return Info{}, fmt.Errorf("TSA 証明書チェーンの検証に失敗しました: %w", err)
		}
	}

	return Info{
		GenTime:     tst.GenTime.UTC(),
		Accuracy:    tst.Accuracy,
		HasAccuracy: tst.HasAccuracy,
		TSA:         formatName(signerCert.Subject),
	}, nil
}

func extractTSTInfo(token []byte) (parsedTSTInfo, error) {
	if len(token) == 0 || len(token) > MaxTokenSize {
		return parsedTSTInfo{}, errors.New("時刻証明のサイズが不正です")
	}
	sd, err := parseContentInfoSignedData(token)
	if err != nil {
		return parsedTSTInfo{}, err
	}
	return parseTSTInfo(sd.EContent)
}

func parseContentInfoSignedData(token []byte) (parsedSignedData, error) {
	var ciSeq asn1.RawValue
	rest, err := asn1.Unmarshal(token, &ciSeq)
	if err != nil || len(rest) != 0 || ciSeq.Class != asn1.ClassUniversal || ciSeq.Tag != asn1.TagSequence || !ciSeq.IsCompound {
		return parsedSignedData{}, errors.New("ContentInfo の ASN.1 構造が不正です")
	}

	var ct asn1.ObjectIdentifier
	ciRest, err := asn1.Unmarshal(ciSeq.Bytes, &ct)
	if err != nil {
		return parsedSignedData{}, errors.New("ContentInfo.contentType を解析できません")
	}
	if !ct.Equal(oidSignedData) {
		return parsedSignedData{}, errors.New("ContentInfo.contentType が signedData ではありません")
	}

	var contentTag asn1.RawValue
	ciRest, err = asn1.Unmarshal(ciRest, &contentTag)
	if err != nil || len(ciRest) != 0 || contentTag.Class != asn1.ClassContextSpecific || contentTag.Tag != 0 || !contentTag.IsCompound {
		return parsedSignedData{}, errors.New("ContentInfo.content の ASN.1 構造が不正です")
	}

	var sdSeq asn1.RawValue
	sdOuterRest, err := asn1.Unmarshal(contentTag.Bytes, &sdSeq)
	if err != nil || len(sdOuterRest) != 0 || sdSeq.Class != asn1.ClassUniversal || sdSeq.Tag != asn1.TagSequence || !sdSeq.IsCompound {
		return parsedSignedData{}, errors.New("SignedData の ASN.1 構造が不正です")
	}

	b := sdSeq.Bytes
	var version int
	b, err = asn1.Unmarshal(b, &version)
	if err != nil {
		return parsedSignedData{}, errors.New("SignedData.version を解析できません")
	}

	var digestAlgs asn1.RawValue
	b, err = asn1.Unmarshal(b, &digestAlgs)
	if err != nil || digestAlgs.Class != asn1.ClassUniversal || digestAlgs.Tag != asn1.TagSet || !digestAlgs.IsCompound {
		return parsedSignedData{}, errors.New("SignedData.digestAlgorithms を解析できません")
	}

	var encapSeq asn1.RawValue
	b, err = asn1.Unmarshal(b, &encapSeq)
	if err != nil || encapSeq.Class != asn1.ClassUniversal || encapSeq.Tag != asn1.TagSequence || !encapSeq.IsCompound {
		return parsedSignedData{}, errors.New("SignedData.encapContentInfo を解析できません")
	}
	eContent, err := parseEncapContentInfo(encapSeq.Bytes)
	if err != nil {
		return parsedSignedData{}, err
	}

	var certs []*x509.Certificate
	var next asn1.RawValue
	b, err = asn1.Unmarshal(b, &next)
	if err != nil {
		return parsedSignedData{}, errors.New("SignedData の要素が不足しています")
	}
	if next.Class == asn1.ClassContextSpecific && next.Tag == 0 && next.IsCompound {
		certs, err = parseCertificateSet(next.Bytes)
		if err != nil {
			return parsedSignedData{}, err
		}
		b, err = asn1.Unmarshal(b, &next)
		if err != nil {
			return parsedSignedData{}, errors.New("SignedData に signerInfos がありません")
		}
	}
	if next.Class == asn1.ClassContextSpecific && next.Tag == 1 && next.IsCompound {
		// crls [1] IMPLICIT OPTIONAL: 読み飛ばす
		b, err = asn1.Unmarshal(b, &next)
		if err != nil {
			return parsedSignedData{}, errors.New("SignedData に signerInfos がありません")
		}
	}
	if len(b) != 0 {
		return parsedSignedData{}, errors.New("SignedData に余分なデータがあります")
	}
	if next.Class != asn1.ClassUniversal || next.Tag != asn1.TagSet || !next.IsCompound {
		return parsedSignedData{}, errors.New("SignedData.signerInfos の ASN.1 構造が不正です")
	}

	var signerInfos []asn1.RawValue
	siBytes := next.Bytes
	for len(siBytes) > 0 {
		var siRaw asn1.RawValue
		siBytes, err = asn1.Unmarshal(siBytes, &siRaw)
		if err != nil {
			return parsedSignedData{}, errors.New("SignedData.signerInfos の要素を解析できません")
		}
		signerInfos = append(signerInfos, siRaw)
	}

	return parsedSignedData{
		EContent:    eContent,
		Certs:       certs,
		SignerInfos: signerInfos,
	}, nil
}

func parseEncapContentInfo(b []byte) ([]byte, error) {
	var eContentType asn1.ObjectIdentifier
	b, err := asn1.Unmarshal(b, &eContentType)
	if err != nil {
		return nil, errors.New("encapContentInfo.eContentType を解析できません")
	}
	if !eContentType.Equal(oidCTTestInfo) {
		return nil, errors.New("encapContentInfo.eContentType が id-ct-TSTInfo ではありません")
	}
	var eContentTag asn1.RawValue
	b, err = asn1.Unmarshal(b, &eContentTag)
	if err != nil || len(b) != 0 || eContentTag.Class != asn1.ClassContextSpecific || eContentTag.Tag != 0 || !eContentTag.IsCompound {
		return nil, errors.New("encapContentInfo.eContent がありません")
	}
	var eContent []byte
	rest, err := asn1.Unmarshal(eContentTag.Bytes, &eContent)
	if err != nil || len(rest) != 0 {
		return nil, errors.New("encapContentInfo.eContent を解析できません")
	}
	return eContent, nil
}

func parseCertificateSet(b []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	for len(b) > 0 {
		var rv asn1.RawValue
		var err error
		b, err = asn1.Unmarshal(b, &rv)
		if err != nil {
			return nil, errors.New("証明書セットの ASN.1 構造が不正です")
		}
		if rv.Class == asn1.ClassUniversal && rv.Tag == asn1.TagSequence && rv.IsCompound {
			cert, err := x509.ParseCertificate(rv.FullBytes)
			if err != nil {
				return nil, fmt.Errorf("トークン内の証明書を解析できません: %w", err)
			}
			certs = append(certs, cert)
		}
	}
	return certs, nil
}

func parseTSTInfo(b []byte) (parsedTSTInfo, error) {
	var seq asn1.RawValue
	rest, err := asn1.Unmarshal(b, &seq)
	if err != nil || len(rest) != 0 || seq.Class != asn1.ClassUniversal || seq.Tag != asn1.TagSequence || !seq.IsCompound {
		return parsedTSTInfo{}, errors.New("TSTInfo の ASN.1 構造が不正です")
	}
	inner := seq.Bytes
	var out parsedTSTInfo

	inner, err = asn1.Unmarshal(inner, &out.Version)
	if err != nil || out.Version != 1 {
		return parsedTSTInfo{}, errors.New("TSTInfo.version が 1 ではありません")
	}
	inner, err = asn1.Unmarshal(inner, &out.Policy)
	if err != nil {
		return parsedTSTInfo{}, errors.New("TSTInfo.policy を解析できません")
	}
	inner, err = asn1.Unmarshal(inner, &out.MessageImprint)
	if err != nil {
		return parsedTSTInfo{}, errors.New("TSTInfo.messageImprint を解析できません")
	}
	inner, err = asn1.Unmarshal(inner, &out.SerialNumber)
	if err != nil || out.SerialNumber == nil {
		return parsedTSTInfo{}, errors.New("TSTInfo.serialNumber を解析できません")
	}
	var genTimeRaw asn1.RawValue
	inner, err = asn1.Unmarshal(inner, &genTimeRaw)
	if err != nil || genTimeRaw.Class != asn1.ClassUniversal || genTimeRaw.Tag != asn1.TagGeneralizedTime || genTimeRaw.IsCompound {
		return parsedTSTInfo{}, errors.New("TSTInfo.genTime が GeneralizedTime ではありません")
	}
	out.GenTime, err = parseGeneralizedTimeZ(genTimeRaw.Bytes)
	if err != nil {
		return parsedTSTInfo{}, err
	}

	// Optional fields: accuracy (SEQUENCE), ordering (BOOLEAN), nonce (INTEGER), tsa ([0]), extensions ([1])
	stage := 0
	for len(inner) > 0 {
		var rv asn1.RawValue
		inner, err = asn1.Unmarshal(inner, &rv)
		if err != nil {
			return parsedTSTInfo{}, errors.New("TSTInfo の任意フィールドを解析できません")
		}
		switch {
		case stage < 1 && rv.Class == asn1.ClassUniversal && rv.Tag == asn1.TagSequence && rv.IsCompound:
			acc, err := parseAccuracy(rv.Bytes)
			if err != nil {
				return parsedTSTInfo{}, err
			}
			out.Accuracy = acc
			out.HasAccuracy = true
			stage = 1
		case stage < 2 && rv.Class == asn1.ClassUniversal && rv.Tag == asn1.TagBoolean && !rv.IsCompound:
			var ordering bool
			if r, err := asn1.Unmarshal(rv.FullBytes, &ordering); err != nil || len(r) != 0 {
				return parsedTSTInfo{}, errors.New("TSTInfo.ordering を解析できません")
			}
			stage = 2
		case stage < 3 && rv.Class == asn1.ClassUniversal && rv.Tag == asn1.TagInteger && !rv.IsCompound:
			var nonce *big.Int
			if r, err := asn1.Unmarshal(rv.FullBytes, &nonce); err != nil || len(r) != 0 {
				return parsedTSTInfo{}, errors.New("TSTInfo.nonce を解析できません")
			}
			out.Nonce = nonce
			stage = 3
		case stage < 4 && rv.Class == asn1.ClassContextSpecific && rv.Tag == 0 && rv.IsCompound:
			stage = 4
		case stage < 5 && rv.Class == asn1.ClassContextSpecific && rv.Tag == 1 && rv.IsCompound:
			stage = 5
		default:
			return parsedTSTInfo{}, errors.New("TSTInfo に不正なフィールドがあります")
		}
	}
	return out, nil
}

func parseGeneralizedTimeZ(raw []byte) (time.Time, error) {
	if len(raw) < 15 || raw[len(raw)-1] != 'Z' {
		return time.Time{}, errors.New("TSTInfo.genTime は Z 付きの GeneralizedTime である必要があります")
	}
	for i := 0; i < 14; i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return time.Time{}, errors.New("TSTInfo.genTime の日時形式が不正です")
		}
	}
	base, err := time.Parse("20060102150405", string(raw[:14]))
	if err != nil {
		return time.Time{}, errors.New("TSTInfo.genTime の日時が不正です")
	}
	nsec := 0
	if len(raw) > 15 {
		if raw[14] != '.' || len(raw) == 16 {
			return time.Time{}, errors.New("TSTInfo.genTime の小数秒が不正です")
		}
		frac := raw[15 : len(raw)-1]
		for _, c := range frac {
			if c < '0' || c > '9' {
				return time.Time{}, errors.New("TSTInfo.genTime の小数秒が不正です")
			}
		}
		if len(frac) > 9 {
			frac = frac[:9]
		}
		var padded [9]byte
		for i := range padded {
			padded[i] = '0'
		}
		copy(padded[:], frac)
		v, err := strconv.Atoi(string(padded[:]))
		if err != nil {
			return time.Time{}, errors.New("TSTInfo.genTime の小数秒が不正です")
		}
		nsec = v
	}
	return time.Date(base.Year(), base.Month(), base.Day(), base.Hour(), base.Minute(), base.Second(), nsec, time.UTC), nil
}

func parseAccuracy(b []byte) (time.Duration, error) {
	var seconds, millis, micros int64
	stage := 0
	for len(b) > 0 {
		var rv asn1.RawValue
		var err error
		b, err = asn1.Unmarshal(b, &rv)
		if err != nil {
			return 0, errors.New("TSTInfo.accuracy を解析できません")
		}
		switch {
		case stage < 1 && rv.Class == asn1.ClassUniversal && rv.Tag == asn1.TagInteger && !rv.IsCompound:
			var v int64
			if r, err := asn1.Unmarshal(rv.FullBytes, &v); err != nil || len(r) != 0 || v < 0 || v > math.MaxInt64/int64(time.Second) {
				return 0, errors.New("TSTInfo.accuracy.seconds が不正です")
			}
			seconds = v
			stage = 1
		case stage < 2 && rv.Class == asn1.ClassContextSpecific && rv.Tag == 0 && !rv.IsCompound:
			v, err := parseImplicitNonNegativeInt(rv.Bytes, 999)
			if err != nil {
				return 0, errors.New("TSTInfo.accuracy.millis が不正です")
			}
			millis = v
			stage = 2
		case stage < 3 && rv.Class == asn1.ClassContextSpecific && rv.Tag == 1 && !rv.IsCompound:
			v, err := parseImplicitNonNegativeInt(rv.Bytes, 999)
			if err != nil {
				return 0, errors.New("TSTInfo.accuracy.micros が不正です")
			}
			micros = v
			stage = 3
		default:
			return 0, errors.New("TSTInfo.accuracy に不正なフィールドがあります")
		}
	}
	d := time.Duration(seconds) * time.Second
	extra := time.Duration(millis)*time.Millisecond + time.Duration(micros)*time.Microsecond
	if extra > time.Duration(math.MaxInt64)-d {
		return 0, errors.New("TSTInfo.accuracy が範囲外です")
	}
	return d + extra, nil
}

func parseImplicitNonNegativeInt(raw []byte, maxVal int64) (int64, error) {
	if len(raw) == 0 {
		return 0, errors.New("整数が空です")
	}
	tlv := make([]byte, 0, len(raw)+2)
	tlv = append(tlv, byte(asn1.TagInteger))
	if len(raw) >= 128 {
		return 0, errors.New("整数が長すぎます")
	}
	tlv = append(tlv, byte(len(raw)))
	tlv = append(tlv, raw...)
	var v int64
	rest, err := asn1.Unmarshal(tlv, &v)
	if err != nil || len(rest) != 0 || v < 0 || v > maxVal {
		return 0, errors.New("整数が範囲外です")
	}
	return v, nil
}

func parseSignerInfo(raw []byte) (parsedSignerInfo, error) {
	var seq asn1.RawValue
	rest, err := asn1.Unmarshal(raw, &seq)
	if err != nil || len(rest) != 0 || seq.Class != asn1.ClassUniversal || seq.Tag != asn1.TagSequence || !seq.IsCompound {
		return parsedSignerInfo{}, errors.New("SignerInfo の ASN.1 構造が不正です")
	}
	b := seq.Bytes
	var out parsedSignerInfo

	b, err = asn1.Unmarshal(b, &out.Version)
	if err != nil {
		return parsedSignerInfo{}, errors.New("SignerInfo.version を解析できません")
	}

	var sid asn1.RawValue
	b, err = asn1.Unmarshal(b, &sid)
	if err != nil {
		return parsedSignerInfo{}, errors.New("SignerInfo.sid を解析できません")
	}
	switch {
	case sid.Class == asn1.ClassUniversal && sid.Tag == asn1.TagSequence && sid.IsCompound:
		var ias issuerAndSerialNumber
		if r, err := asn1.Unmarshal(sid.FullBytes, &ias); err != nil || len(r) != 0 || ias.SerialNumber == nil {
			return parsedSignerInfo{}, errors.New("SignerInfo.sid(issuerAndSerialNumber) を解析できません")
		}
		out.IssuerRaw = ias.Issuer.FullBytes
		out.SerialNumber = ias.SerialNumber
	case sid.Class == asn1.ClassContextSpecific && sid.Tag == 0 && !sid.IsCompound:
		if len(sid.Bytes) == 0 {
			return parsedSignerInfo{}, errors.New("SignerInfo.sid(subjectKeyIdentifier) が空です")
		}
		out.UseSKI = true
		out.SubjectKeyID = sid.Bytes
	default:
		return parsedSignerInfo{}, errors.New("SignerInfo.sid の形式が不正です")
	}

	b, err = asn1.Unmarshal(b, &out.DigestAlgorithm)
	if err != nil {
		return parsedSignerInfo{}, errors.New("SignerInfo.digestAlgorithm を解析できません")
	}

	var signedAttrs asn1.RawValue
	b, err = asn1.Unmarshal(b, &signedAttrs)
	if err != nil || signedAttrs.Class != asn1.ClassContextSpecific || signedAttrs.Tag != 0 || !signedAttrs.IsCompound {
		return parsedSignerInfo{}, errors.New("SignerInfo に署名属性がありません")
	}
	out.SignedAttrsRaw = signedAttrs.FullBytes
	out.SignedAttrsBody = signedAttrs.Bytes

	b, err = asn1.Unmarshal(b, &out.SignatureAlgorithm)
	if err != nil {
		return parsedSignerInfo{}, errors.New("SignerInfo.signatureAlgorithm を解析できません")
	}

	b, err = asn1.Unmarshal(b, &out.Signature)
	if err != nil {
		return parsedSignerInfo{}, errors.New("SignerInfo.signature を解析できません")
	}

	if len(b) > 0 {
		var unsignedAttrs asn1.RawValue
		b, err = asn1.Unmarshal(b, &unsignedAttrs)
		if err != nil || len(b) != 0 || unsignedAttrs.Class != asn1.ClassContextSpecific || unsignedAttrs.Tag != 1 || !unsignedAttrs.IsCompound {
			return parsedSignerInfo{}, errors.New("SignerInfo に不正な後続データがあります")
		}
	}
	return out, nil
}

func parseSignedAttrs(b []byte) ([]parsedAttribute, error) {
	if len(b) == 0 {
		return nil, errors.New("署名属性が空です")
	}
	var attrs []parsedAttribute
	for len(b) > 0 {
		var seq asn1.RawValue
		var err error
		b, err = asn1.Unmarshal(b, &seq)
		if err != nil || seq.Class != asn1.ClassUniversal || seq.Tag != asn1.TagSequence || !seq.IsCompound {
			return nil, errors.New("署名属性の要素を解析できません")
		}
		var attrType asn1.ObjectIdentifier
		inner, err := asn1.Unmarshal(seq.Bytes, &attrType)
		if err != nil {
			return nil, errors.New("署名属性の OID を解析できません")
		}
		var valSet asn1.RawValue
		inner, err = asn1.Unmarshal(inner, &valSet)
		if err != nil || len(inner) != 0 || valSet.Class != asn1.ClassUniversal || valSet.Tag != asn1.TagSet || !valSet.IsCompound {
			return nil, errors.New("署名属性の値セットを解析できません")
		}
		var vals []asn1.RawValue
		vb := valSet.Bytes
		for len(vb) > 0 {
			var v asn1.RawValue
			vb, err = asn1.Unmarshal(vb, &v)
			if err != nil {
				return nil, errors.New("署名属性の値を解析できません")
			}
			vals = append(vals, v)
		}
		attrs = append(attrs, parsedAttribute{Type: attrType, Values: vals})
	}
	return attrs, nil
}

func selectSignerCert(certs []*x509.Certificate, si parsedSignerInfo) (*x509.Certificate, error) {
	var matched *x509.Certificate
	for _, cert := range certs {
		var ok bool
		if si.UseSKI {
			ok = len(cert.SubjectKeyId) > 0 && bytes.Equal(cert.SubjectKeyId, si.SubjectKeyID)
		} else {
			ok = bytes.Equal(cert.RawIssuer, si.IssuerRaw) && cert.SerialNumber != nil && cert.SerialNumber.Cmp(si.SerialNumber) == 0
		}
		if !ok {
			continue
		}
		if matched != nil && !bytes.Equal(matched.Raw, cert.Raw) {
			return nil, errors.New("signerInfo の sid に一致する証明書が複数あります")
		}
		matched = cert
	}
	if matched == nil {
		return nil, errors.New("トークン内に署名者の証明書が見つかりません")
	}
	return matched, nil
}

func verifyESSV1(raw []byte, cert *x509.Certificate) error {
	var scSeq asn1.RawValue
	rest, err := asn1.Unmarshal(raw, &scSeq)
	if err != nil || len(rest) != 0 || scSeq.Class != asn1.ClassUniversal || scSeq.Tag != asn1.TagSequence || !scSeq.IsCompound {
		return errors.New("signingCertificate 属性を解析できません")
	}
	var certsSeq asn1.RawValue
	inner, err := asn1.Unmarshal(scSeq.Bytes, &certsSeq)
	if err != nil || certsSeq.Class != asn1.ClassUniversal || certsSeq.Tag != asn1.TagSequence || !certsSeq.IsCompound {
		return errors.New("signingCertificate.certs を解析できません")
	}
	if len(inner) > 0 {
		// policies SEQUENCE OF PolicyInformation OPTIONAL
		var policies asn1.RawValue
		inner, err = asn1.Unmarshal(inner, &policies)
		if err != nil || len(inner) != 0 || policies.Class != asn1.ClassUniversal || policies.Tag != asn1.TagSequence || !policies.IsCompound {
			return errors.New("signingCertificate.policies が不正です")
		}
	}
	if len(certsSeq.Bytes) == 0 {
		return errors.New("signingCertificate.certs が空です")
	}
	var firstCertID asn1.RawValue
	if _, err := asn1.Unmarshal(certsSeq.Bytes, &firstCertID); err != nil || firstCertID.Class != asn1.ClassUniversal || firstCertID.Tag != asn1.TagSequence || !firstCertID.IsCompound {
		return errors.New("ESSCertID を解析できません")
	}
	var certHash []byte
	idRest, err := asn1.Unmarshal(firstCertID.Bytes, &certHash)
	if err != nil {
		return errors.New("ESSCertID.certHash を解析できません")
	}
	expected := sha1.Sum(cert.Raw)
	if len(certHash) != len(expected) || subtle.ConstantTimeCompare(certHash, expected[:]) != 1 {
		return errors.New("signingCertificate の証明書ハッシュが署名者の証明書と一致しません")
	}
	if len(idRest) > 0 {
		if err := verifyESSIssuerSerial(idRest, cert); err != nil {
			return err
		}
	}
	return nil
}

func verifyESSV2(raw []byte, cert *x509.Certificate) error {
	var scSeq asn1.RawValue
	rest, err := asn1.Unmarshal(raw, &scSeq)
	if err != nil || len(rest) != 0 || scSeq.Class != asn1.ClassUniversal || scSeq.Tag != asn1.TagSequence || !scSeq.IsCompound {
		return errors.New("signingCertificateV2 属性を解析できません")
	}
	var certsSeq asn1.RawValue
	inner, err := asn1.Unmarshal(scSeq.Bytes, &certsSeq)
	if err != nil || certsSeq.Class != asn1.ClassUniversal || certsSeq.Tag != asn1.TagSequence || !certsSeq.IsCompound {
		return errors.New("signingCertificateV2.certs を解析できません")
	}
	if len(inner) > 0 {
		var policies asn1.RawValue
		inner, err = asn1.Unmarshal(inner, &policies)
		if err != nil || len(inner) != 0 || policies.Class != asn1.ClassUniversal || policies.Tag != asn1.TagSequence || !policies.IsCompound {
			return errors.New("signingCertificateV2.policies が不正です")
		}
	}
	if len(certsSeq.Bytes) == 0 {
		return errors.New("signingCertificateV2.certs が空です")
	}
	var firstCertID asn1.RawValue
	if _, err := asn1.Unmarshal(certsSeq.Bytes, &firstCertID); err != nil || firstCertID.Class != asn1.ClassUniversal || firstCertID.Tag != asn1.TagSequence || !firstCertID.IsCompound {
		return errors.New("ESSCertIDv2 を解析できません")
	}

	idBytes := firstCertID.Bytes
	hashFunc := crypto.SHA256
	var firstElem asn1.RawValue
	afterFirst, err := asn1.Unmarshal(idBytes, &firstElem)
	if err != nil {
		return errors.New("ESSCertIDv2 の要素を解析できません")
	}
	var certHash []byte
	var idRest []byte
	if firstElem.Class == asn1.ClassUniversal && firstElem.Tag == asn1.TagSequence && firstElem.IsCompound {
		var hashAlg pkix.AlgorithmIdentifier
		if r, err := asn1.Unmarshal(firstElem.FullBytes, &hashAlg); err != nil || len(r) != 0 {
			return errors.New("ESSCertIDv2.hashAlgorithm を解析できません")
		}
		hashFunc, err = supportedDigestHash(hashAlg.Algorithm, hashAlg.Parameters)
		if err != nil {
			return fmt.Errorf("ESSCertIDv2.hashAlgorithm が不正です: %w", err)
		}
		idRest, err = asn1.Unmarshal(afterFirst, &certHash)
		if err != nil {
			return errors.New("ESSCertIDv2.certHash を解析できません")
		}
	} else {
		if r, err := asn1.Unmarshal(firstElem.FullBytes, &certHash); err != nil || len(r) != 0 {
			return errors.New("ESSCertIDv2.certHash を解析できません")
		}
		idRest = afterFirst
	}

	h := hashFunc.New()
	h.Write(cert.Raw)
	expected := h.Sum(nil)
	if len(certHash) != len(expected) || subtle.ConstantTimeCompare(certHash, expected) != 1 {
		return errors.New("signingCertificateV2 の証明書ハッシュが署名者の証明書と一致しません")
	}
	if len(idRest) > 0 {
		if err := verifyESSIssuerSerial(idRest, cert); err != nil {
			return err
		}
	}
	return nil
}

func verifyESSIssuerSerial(raw []byte, cert *x509.Certificate) error {
	var isSeq asn1.RawValue
	rest, err := asn1.Unmarshal(raw, &isSeq)
	if err != nil || len(rest) != 0 || isSeq.Class != asn1.ClassUniversal || isSeq.Tag != asn1.TagSequence || !isSeq.IsCompound {
		return errors.New("ESS の issuerSerial を解析できません")
	}
	var generalNames asn1.RawValue
	inner, err := asn1.Unmarshal(isSeq.Bytes, &generalNames)
	if err != nil || generalNames.Class != asn1.ClassUniversal || generalNames.Tag != asn1.TagSequence || !generalNames.IsCompound {
		return errors.New("ESS の issuerSerial.issuer を解析できません")
	}
	var serial *big.Int
	inner, err = asn1.Unmarshal(inner, &serial)
	if err != nil || len(inner) != 0 || serial == nil {
		return errors.New("ESS の issuerSerial.serialNumber を解析できません")
	}
	if cert.SerialNumber == nil || serial.Cmp(cert.SerialNumber) != 0 {
		return errors.New("ESS の issuerSerial.serialNumber が署名者の証明書と一致しません")
	}
	gnBytes := generalNames.Bytes
	matchedDirName := false
	for len(gnBytes) > 0 {
		var gn asn1.RawValue
		gnBytes, err = asn1.Unmarshal(gnBytes, &gn)
		if err != nil {
			return errors.New("ESS の issuerSerial.issuer の要素を解析できません")
		}
		if gn.Class == asn1.ClassContextSpecific && gn.Tag == 4 && gn.IsCompound {
			if !bytes.Equal(gn.Bytes, cert.RawIssuer) {
				return errors.New("ESS の issuerSerial.issuer が署名者の証明書と一致しません")
			}
			matchedDirName = true
		}
	}
	if !matchedDirName {
		return errors.New("ESS の issuerSerial.issuer に directoryName がありません")
	}
	return nil
}

func verifyTimeStampingEKU(cert *x509.Certificate) error {
	var found *pkix.Extension
	for i := range cert.Extensions {
		if cert.Extensions[i].Id.Equal(oidExtKeyUsage) {
			if found != nil {
				return errors.New("署名者の証明書に拡張鍵用途が複数あります")
			}
			found = &cert.Extensions[i]
		}
	}
	if found == nil {
		return errors.New("署名者の証明書に拡張鍵用途(EKU)がありません")
	}
	if !found.Critical {
		return errors.New("署名者の証明書の拡張鍵用途(EKU)が critical ではありません")
	}
	var oids []asn1.ObjectIdentifier
	rest, err := asn1.Unmarshal(found.Value, &oids)
	if err != nil || len(rest) != 0 {
		return errors.New("署名者の証明書の拡張鍵用途(EKU)を解析できません")
	}
	if len(oids) != 1 || !oids[0].Equal(oidKPTimeStamping) {
		return errors.New("署名者の証明書の拡張鍵用途(EKU)は id-kp-timeStamping の 1 個だけである必要があります")
	}
	return nil
}

func verifyCMSSignature(pub any, digestHash crypto.Hash, sigAlg pkix.AlgorithmIdentifier, data, sig []byte) error {
	h := digestHash.New()
	h.Write(data)
	sum := h.Sum(nil)

	algOID := sigAlg.Algorithm
	switch {
	case algOID.Equal(oidRSAEncryption),
		algOID.Equal(oidSHA256WithRSAEncryption),
		algOID.Equal(oidSHA384WithRSAEncryption),
		algOID.Equal(oidSHA512WithRSAEncryption):
		if !isNullOrEmpty(sigAlg.Parameters) {
			return errors.New("RSA 署名アルゴリズムのパラメータが不正です")
		}
		if err := checkCombinedHashMatch(algOID, digestHash); err != nil {
			return err
		}
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok {
			return errors.New("署名者の公開鍵が RSA ではありません")
		}
		if rsaPub.N.BitLen() < 2048 {
			return errors.New("RSA 公開鍵の鍵長は 2048 bit 以上である必要があります")
		}
		if err := rsa.VerifyPKCS1v15(rsaPub, digestHash, sum, sig); err != nil {
			return errors.New("RSA 署名の検証に失敗しました")
		}
		return nil

	case algOID.Equal(oidRSAPSS):
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok {
			return errors.New("署名者の公開鍵が RSA ではありません")
		}
		if rsaPub.N.BitLen() < 2048 {
			return errors.New("RSA 公開鍵の鍵長は 2048 bit 以上である必要があります")
		}
		saltLen, err := parseAndValidatePSSParams(sigAlg.Parameters, digestHash)
		if err != nil {
			return err
		}
		opts := &rsa.PSSOptions{SaltLength: saltLen, Hash: digestHash}
		if err := rsa.VerifyPSS(rsaPub, digestHash, sum, sig, opts); err != nil {
			return errors.New("RSA-PSS 署名の検証に失敗しました")
		}
		return nil

	case algOID.Equal(oidECPublicKey),
		algOID.Equal(oidECDSAWithSHA256),
		algOID.Equal(oidECDSAWithSHA384),
		algOID.Equal(oidECDSAWithSHA512):
		if !isNullOrEmpty(sigAlg.Parameters) {
			return errors.New("ECDSA 署名アルゴリズムのパラメータが不正です")
		}
		if err := checkCombinedHashMatch(algOID, digestHash); err != nil {
			return err
		}
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return errors.New("署名者の公開鍵が ECDSA ではありません")
		}
		if ecPub.Curve != elliptic.P256() && ecPub.Curve != elliptic.P384() && ecPub.Curve != elliptic.P521() {
			return errors.New("対応していない ECDSA 曲線です(P-256 / P-384 / P-521 のみ対応)")
		}
		if !ecdsa.VerifyASN1(ecPub, sum, sig) {
			return errors.New("ECDSA 署名の検証に失敗しました")
		}
		return nil

	default:
		return errors.New("対応していない署名方式です")
	}
}

func checkCombinedHashMatch(algOID asn1.ObjectIdentifier, digestHash crypto.Hash) error {
	switch {
	case algOID.Equal(oidSHA256WithRSAEncryption), algOID.Equal(oidECDSAWithSHA256):
		if digestHash != crypto.SHA256 {
			return errors.New("signatureAlgorithm と digestAlgorithm のハッシュ方式が一致しません")
		}
	case algOID.Equal(oidSHA384WithRSAEncryption), algOID.Equal(oidECDSAWithSHA384):
		if digestHash != crypto.SHA384 {
			return errors.New("signatureAlgorithm と digestAlgorithm のハッシュ方式が一致しません")
		}
	case algOID.Equal(oidSHA512WithRSAEncryption), algOID.Equal(oidECDSAWithSHA512):
		if digestHash != crypto.SHA512 {
			return errors.New("signatureAlgorithm と digestAlgorithm のハッシュ方式が一致しません")
		}
	}
	return nil
}

func parseAndValidatePSSParams(params asn1.RawValue, digestHash crypto.Hash) (int, error) {
	if len(params.FullBytes) == 0 || params.Class != asn1.ClassUniversal || params.Tag != asn1.TagSequence || !params.IsCompound {
		return 0, errors.New("RSA-PSS パラメータが不足または不正です")
	}
	var (
		hasHashAlg bool
		hasMGFAlg  bool
		saltLen    = 20
		trailer    = 1
		stage      = 0
	)
	b := params.Bytes
	for len(b) > 0 {
		var rv asn1.RawValue
		var err error
		b, err = asn1.Unmarshal(b, &rv)
		if err != nil || rv.Class != asn1.ClassContextSpecific || !rv.IsCompound {
			return 0, errors.New("RSA-PSS パラメータの要素を解析できません")
		}
		switch {
		case stage < 1 && rv.Tag == 0:
			var hashAlg pkix.AlgorithmIdentifier
			if r, err := asn1.Unmarshal(rv.Bytes, &hashAlg); err != nil || len(r) != 0 {
				return 0, errors.New("RSA-PSS の hashAlgorithm を解析できません")
			}
			h, err := supportedDigestHash(hashAlg.Algorithm, hashAlg.Parameters)
			if err != nil || h != digestHash {
				return 0, errors.New("RSA-PSS の hashAlgorithm が digestAlgorithm と一致しません")
			}
			hasHashAlg = true
			stage = 1
		case stage < 2 && rv.Tag == 1:
			var mgfAlg pkix.AlgorithmIdentifier
			if r, err := asn1.Unmarshal(rv.Bytes, &mgfAlg); err != nil || len(r) != 0 || !mgfAlg.Algorithm.Equal(oidMGF1) {
				return 0, errors.New("RSA-PSS の maskGenAlgorithm が MGF1 ではありません")
			}
			var mgfHashAlg pkix.AlgorithmIdentifier
			if r, err := asn1.Unmarshal(mgfAlg.Parameters.FullBytes, &mgfHashAlg); err != nil || len(r) != 0 {
				return 0, errors.New("RSA-PSS の MGF1 ハッシュを解析できません")
			}
			h, err := supportedDigestHash(mgfHashAlg.Algorithm, mgfHashAlg.Parameters)
			if err != nil || h != digestHash {
				return 0, errors.New("RSA-PSS の MGF1 ハッシュが digestAlgorithm と一致しません")
			}
			hasMGFAlg = true
			stage = 2
		case stage < 3 && rv.Tag == 2:
			var s int
			if r, err := asn1.Unmarshal(rv.Bytes, &s); err != nil || len(r) != 0 || s < 0 {
				return 0, errors.New("RSA-PSS の saltLength が不正です")
			}
			saltLen = s
			stage = 3
		case stage < 4 && rv.Tag == 3:
			var t int
			if r, err := asn1.Unmarshal(rv.Bytes, &t); err != nil || len(r) != 0 || t != 1 {
				return 0, errors.New("RSA-PSS の trailerField が 1 ではありません")
			}
			trailer = t
			stage = 4
		default:
			return 0, errors.New("RSA-PSS パラメータに不正なフィールドがあります")
		}
	}
	if !hasHashAlg || !hasMGFAlg || trailer != 1 {
		return 0, errors.New("RSA-PSS のハッシュおよび MGF1 のハッシュが digestAlgorithm と一致しません")
	}
	return saltLen, nil
}
