package timestamptest

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	_ "crypto/sha256"
	_ "crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"sort"
	"time"
)

type KeyType int

const (
	KeyRSA2048 KeyType = iota
	KeyRSA1024
	KeyECDSAP256
	KeyECDSAP384
	KeyEd25519
)

type EKUMode int

const (
	EKUValid EKUMode = iota
	EKUMissing
	EKUNonCritical
	EKUExtraUsage
	// EKUDuplicate は id-kp-timeStamping を 2 個並べた EKU を付けます(「1 個だけ」の検査の確認用)。
	EKUDuplicate
)

type ESSMode int

const (
	ESSDefault ESSMode = iota
	ESSV2
	ESSV1
	ESSNone
	ESSWrongCert
)

var (
	OIDSignedData              = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	OIDContentType             = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	OIDMessageDigest           = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	OIDSigningTime             = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 5}
	OIDCTTSTInfo               = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4}
	OIDSigningCertificate      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 12}
	OIDSigningCertificateV2    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 47}
	OIDSHA1                    = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	OIDSHA256                  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	OIDSHA384                  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	OIDSHA512                  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
	OIDRSAEncryption           = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	OIDRSAPSS                  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
	OIDMGF1                    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 8}
	OIDSHA256WithRSAEncryption = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
	OIDECPublicKey             = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	OIDECDSAWithSHA256         = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	OIDECDSAWithSHA384         = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}
	OIDECDSAWithSHA512         = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 4}
	OIDEd25519                 = asn1.ObjectIdentifier{1, 3, 101, 112}
	OIDExtKeyUsage             = asn1.ObjectIdentifier{2, 5, 29, 37}
	OIDKPTimeStamping          = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 8}
	OIDKPCodeSigning           = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 3}
	OIDTestPolicy              = asn1.ObjectIdentifier{1, 2, 3, 4, 5, 6, 7, 8}
)

type TSAOptions struct {
	KeyType     KeyType
	EKUMode     EKUMode
	SubjectCN   string
	NotBefore   time.Time
	NotAfter    time.Time
	CANotBefore time.Time
	CANotAfter  time.Time
}

type IssueOptions struct {
	GenTime                 time.Time
	Accuracy                time.Duration
	HasAccuracy             bool
	Nonce                   *big.Int
	OverrideImprintDigest   []byte
	ImprintHashOID          asn1.ObjectIdentifier
	DigestOID               asn1.ObjectIdentifier
	UseRSAPSS               bool
	PSSWrongMGF1Hash        bool
	UseECPublicKeySigOID    bool
	UseSKISID               bool
	TamperMessageDigest     bool
	OmitContentType         bool
	WrongContentType        bool
	ESSMode                 ESSMode
	ESSIncludeIssuerSerial  bool
	ESSWrongIssuerSerial    bool
	NonDERAttrOrder         bool
	TamperSignature         bool
	OmitSignedAttrs         bool
	DuplicateSignerInfo     bool
	NonZGenTime             string
	UseUTCTimeGenTime       bool
	ExcludeIntermediateCert bool
	IncludeRootCert         bool
}

type TSA struct {
	RootCert         *x509.Certificate
	RootPEM          []byte
	Roots            *x509.CertPool
	IntermediateCert *x509.Certificate
	TSACert          *x509.Certificate
	tsaKey           crypto.Signer
	keyType          KeyType
	deterministic    bool // only for the public, reproducible vector TSA
}

func NewTSA(opts TSAOptions) (*TSA, error) {
	caNotBefore := opts.CANotBefore
	if caNotBefore.IsZero() {
		caNotBefore = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	}
	caNotAfter := opts.CANotAfter
	if caNotAfter.IsZero() {
		caNotAfter = time.Date(2035, 1, 1, 0, 0, 0, 0, time.UTC)
	}
	notBefore := opts.NotBefore
	if notBefore.IsZero() {
		notBefore = time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	}
	notAfter := opts.NotAfter
	if notAfter.IsZero() {
		notAfter = time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC)
	}
	cn := opts.SubjectCN
	if cn == "" {
		cn = "Test TSA"
	}

	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn + " Root CA", Organization: []string{"Test Org"}},
		NotBefore:             caNotBefore,
		NotAfter:              caNotAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          []byte{1, 2, 3, 4, 5, 6, 7, 8},
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		return nil, err
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		return nil, err
	}

	interKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	interTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: cn + " Intermediate CA", Organization: []string{"Test Org"}},
		NotBefore:             caNotBefore,
		NotAfter:              caNotAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          []byte{2, 2, 3, 4, 5, 6, 7, 8},
	}
	interDER, err := x509.CreateCertificate(rand.Reader, interTmpl, rootCert, &interKey.PublicKey, rootKey)
	if err != nil {
		return nil, err
	}
	interCert, err := x509.ParseCertificate(interDER)
	if err != nil {
		return nil, err
	}

	var tsaKey crypto.Signer
	switch opts.KeyType {
	case KeyRSA2048:
		tsaKey, err = rsa.GenerateKey(rand.Reader, 2048)
	case KeyRSA1024:
		tsaKey, err = rsa.GenerateKey(rand.Reader, 1024)
	case KeyECDSAP256:
		tsaKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case KeyECDSAP384:
		tsaKey, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case KeyEd25519:
		_, priv, gerr := ed25519.GenerateKey(rand.Reader)
		tsaKey, err = priv, gerr
	default:
		return nil, errors.New("unknown key type")
	}
	if err != nil {
		return nil, err
	}

	tsaTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(3),
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"Test Org"}},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		SubjectKeyId:          []byte{3, 2, 3, 4, 5, 6, 7, 8},
	}
	switch opts.EKUMode {
	case EKUValid:
		extVal, err := asn1.Marshal([]asn1.ObjectIdentifier{OIDKPTimeStamping})
		if err != nil {
			return nil, err
		}
		tsaTmpl.ExtraExtensions = append(tsaTmpl.ExtraExtensions, pkix.Extension{
			Id:       OIDExtKeyUsage,
			Critical: true,
			Value:    extVal,
		})
	case EKUNonCritical:
		extVal, err := asn1.Marshal([]asn1.ObjectIdentifier{OIDKPTimeStamping})
		if err != nil {
			return nil, err
		}
		tsaTmpl.ExtraExtensions = append(tsaTmpl.ExtraExtensions, pkix.Extension{
			Id:       OIDExtKeyUsage,
			Critical: false,
			Value:    extVal,
		})
	case EKUExtraUsage:
		extVal, err := asn1.Marshal([]asn1.ObjectIdentifier{OIDKPTimeStamping, OIDKPCodeSigning})
		if err != nil {
			return nil, err
		}
		tsaTmpl.ExtraExtensions = append(tsaTmpl.ExtraExtensions, pkix.Extension{
			Id:       OIDExtKeyUsage,
			Critical: true,
			Value:    extVal,
		})
	case EKUDuplicate:
		extVal, err := asn1.Marshal([]asn1.ObjectIdentifier{OIDKPTimeStamping, OIDKPTimeStamping})
		if err != nil {
			return nil, err
		}
		tsaTmpl.ExtraExtensions = append(tsaTmpl.ExtraExtensions, pkix.Extension{
			Id:       OIDExtKeyUsage,
			Critical: true,
			Value:    extVal,
		})
	case EKUMissing:
		// EKU を付けない
	}

	tsaDER, err := x509.CreateCertificate(rand.Reader, tsaTmpl, interCert, tsaKey.Public(), interKey)
	if err != nil {
		return nil, err
	}
	tsaCert, err := x509.ParseCertificate(tsaDER)
	if err != nil {
		return nil, err
	}

	rootPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})
	roots := x509.NewCertPool()
	roots.AddCert(rootCert)

	return &TSA{
		RootCert:         rootCert,
		RootPEM:          rootPEM,
		Roots:            roots,
		IntermediateCert: interCert,
		TSACert:          tsaCert,
		tsaKey:           tsaKey,
		keyType:          opts.KeyType,
	}, nil
}

func (t *TSA) Issue(digest [32]byte, opts IssueOptions) ([]byte, error) {
	genTime := opts.GenTime
	if genTime.IsZero() {
		genTime = time.Now().UTC()
	}

	imprintOID := opts.ImprintHashOID
	if len(imprintOID) == 0 {
		imprintOID = OIDSHA256
	}
	imprintDigest := digest[:]
	if opts.OverrideImprintDigest != nil {
		imprintDigest = opts.OverrideImprintDigest
	}

	tstInfoDER, err := buildTSTInfo(imprintOID, imprintDigest, genTime, opts)
	if err != nil {
		return nil, err
	}

	digestOID := opts.DigestOID
	if len(digestOID) == 0 {
		digestOID = OIDSHA256
	}
	hashFunc, err := hashFromOID(digestOID)
	if err != nil {
		return nil, err
	}

	var digestAlgDER []byte
	digestAlgDER, err = asn1.Marshal(pkix.AlgorithmIdentifier{
		Algorithm:  digestOID,
		Parameters: asn1.NullRawValue,
	})
	if err != nil {
		return nil, err
	}

	// Build eContent digest
	eh := hashFunc.New()
	eh.Write(tstInfoDER)
	eDigest := eh.Sum(nil)
	if opts.TamperMessageDigest {
		eDigest[0] ^= 0xff
	}

	essMode := opts.ESSMode
	if essMode == ESSDefault {
		essMode = ESSV2
	}

	var signedAttrsField []byte
	var dataToSign []byte
	if !opts.OmitSignedAttrs {
		var attrs [][]byte
		if !opts.OmitContentType {
			ctOID := OIDCTTSTInfo
			if opts.WrongContentType {
				ctOID = OIDSignedData
			}
			ctVal, err := asn1.Marshal(ctOID)
			if err != nil {
				return nil, err
			}
			attrs = append(attrs, buildAttribute(OIDContentType, ctVal))
		}

		mdVal, err := asn1.Marshal(eDigest)
		if err != nil {
			return nil, err
		}
		attrs = append(attrs, buildAttribute(OIDMessageDigest, mdVal))

		switch essMode {
		case ESSV2:
			essVal, err := buildESSV2(t.TSACert, opts.ESSIncludeIssuerSerial, opts.ESSWrongIssuerSerial)
			if err != nil {
				return nil, err
			}
			attrs = append(attrs, buildAttribute(OIDSigningCertificateV2, essVal))
		case ESSV1:
			essVal, err := buildESSV1(t.TSACert, opts.ESSIncludeIssuerSerial, opts.ESSWrongIssuerSerial)
			if err != nil {
				return nil, err
			}
			attrs = append(attrs, buildAttribute(OIDSigningCertificate, essVal))
		case ESSWrongCert:
			essVal, err := buildESSV2(t.IntermediateCert, opts.ESSIncludeIssuerSerial, false)
			if err != nil {
				return nil, err
			}
			attrs = append(attrs, buildAttribute(OIDSigningCertificateV2, essVal))
		case ESSNone:
			// omit ESS
		}

		// 手動で並べる (asn1.Marshal の SET ソートに頼らない)
		sort.Slice(attrs, func(i, j int) bool {
			if opts.NonDERAttrOrder {
				return bytes.Compare(attrs[i], attrs[j]) > 0
			}
			return bytes.Compare(attrs[i], attrs[j]) < 0
		})
		var attrBody bytes.Buffer
		for _, a := range attrs {
			attrBody.Write(a)
		}
		dataToSign = encodeDERTLV(0x31, attrBody.Bytes())
		signedAttrsField = encodeDERTLV(0xA0, attrBody.Bytes())
	} else {
		dataToSign = tstInfoDER
	}

	sigAlgDER, sigBytes, err := t.signCMS(hashFunc, digestOID, dataToSign, opts)
	if err != nil {
		return nil, err
	}
	if opts.TamperSignature && len(sigBytes) > 0 {
		sigBytes[len(sigBytes)-1] ^= 0xff
	}

	siVersion := 1
	var sidDER []byte
	if opts.UseSKISID {
		siVersion = 3
		sidDER = encodeDERTLV(0x80, t.TSACert.SubjectKeyId)
	} else {
		var iasBody bytes.Buffer
		iasBody.Write(t.TSACert.RawIssuer)
		serDER, err := asn1.Marshal(t.TSACert.SerialNumber)
		if err != nil {
			return nil, err
		}
		iasBody.Write(serDER)
		sidDER = encodeDERTLV(0x30, iasBody.Bytes())
	}

	var siBody bytes.Buffer
	verDER, _ := asn1.Marshal(siVersion)
	siBody.Write(verDER)
	siBody.Write(sidDER)
	siBody.Write(digestAlgDER)
	if len(signedAttrsField) > 0 {
		siBody.Write(signedAttrsField)
	}
	siBody.Write(sigAlgDER)
	sigOctet, _ := asn1.Marshal(sigBytes)
	siBody.Write(sigOctet)
	siDER := encodeDERTLV(0x30, siBody.Bytes())

	// EncapsulatedContentInfo
	var eciBody bytes.Buffer
	eContentTypeDER, _ := asn1.Marshal(OIDCTTSTInfo)
	eciBody.Write(eContentTypeDER)
	eContentOctet, _ := asn1.Marshal(tstInfoDER)
	eciBody.Write(encodeDERTLV(0xA0, eContentOctet))
	eciDER := encodeDERTLV(0x30, eciBody.Bytes())

	// Certificates [0] IMPLICIT
	var certsBody bytes.Buffer
	certsBody.Write(t.TSACert.Raw)
	if !opts.ExcludeIntermediateCert {
		certsBody.Write(t.IntermediateCert.Raw)
	}
	if opts.IncludeRootCert {
		certsBody.Write(t.RootCert.Raw)
	}
	certsField := encodeDERTLV(0xA0, certsBody.Bytes())

	// SignerInfos SET OF
	var sisBody bytes.Buffer
	sisBody.Write(siDER)
	if opts.DuplicateSignerInfo {
		sisBody.Write(siDER)
	}
	signerInfosDER := encodeDERTLV(0x31, sisBody.Bytes())

	// SignedData
	var sdBody bytes.Buffer
	sdVerDER, _ := asn1.Marshal(3)
	sdBody.Write(sdVerDER)
	sdBody.Write(encodeDERTLV(0x31, digestAlgDER))
	sdBody.Write(eciDER)
	sdBody.Write(certsField)
	sdBody.Write(signerInfosDER)
	sdDER := encodeDERTLV(0x30, sdBody.Bytes())

	// ContentInfo
	var ciBody bytes.Buffer
	sdOIDDER, _ := asn1.Marshal(OIDSignedData)
	ciBody.Write(sdOIDDER)
	ciBody.Write(encodeDERTLV(0xA0, sdDER))
	return encodeDERTLV(0x30, ciBody.Bytes()), nil
}

func (t *TSA) signCMS(hashFunc crypto.Hash, digestOID asn1.ObjectIdentifier, data []byte, opts IssueOptions) ([]byte, []byte, error) {
	switch key := t.tsaKey.(type) {
	case *rsa.PrivateKey:
		h := hashFunc.New()
		h.Write(data)
		sum := h.Sum(nil)
		if opts.UseRSAPSS {
			saltLen := hashFunc.Size()
			sig, err := rsa.SignPSS(rand.Reader, key, hashFunc, sum, &rsa.PSSOptions{SaltLength: saltLen, Hash: hashFunc})
			if err != nil {
				return nil, nil, err
			}
			mgfHashOID := digestOID
			if opts.PSSWrongMGF1Hash {
				mgfHashOID = OIDSHA384
				if digestOID.Equal(OIDSHA384) {
					mgfHashOID = OIDSHA256
				}
			}
			hashAlgDER, _ := asn1.Marshal(pkix.AlgorithmIdentifier{Algorithm: digestOID, Parameters: asn1.NullRawValue})
			mgfHashAlgDER, _ := asn1.Marshal(pkix.AlgorithmIdentifier{Algorithm: mgfHashOID, Parameters: asn1.NullRawValue})
			mgfAlgDER, _ := asn1.Marshal(pkix.AlgorithmIdentifier{Algorithm: OIDMGF1, Parameters: asn1.RawValue{FullBytes: mgfHashAlgDER}})
			saltDER, _ := asn1.Marshal(saltLen)
			var pssBody bytes.Buffer
			pssBody.Write(encodeDERTLV(0xA0, hashAlgDER))
			pssBody.Write(encodeDERTLV(0xA1, mgfAlgDER))
			pssBody.Write(encodeDERTLV(0xA2, saltDER))
			pssParamsDER := encodeDERTLV(0x30, pssBody.Bytes())
			sigAlgDER, err := asn1.Marshal(pkix.AlgorithmIdentifier{
				Algorithm:  OIDRSAPSS,
				Parameters: asn1.RawValue{FullBytes: pssParamsDER},
			})
			return sigAlgDER, sig, err
		}
		sig, err := rsa.SignPKCS1v15(rand.Reader, key, hashFunc, sum)
		if err != nil {
			return nil, nil, err
		}
		sigAlgDER, err := asn1.Marshal(pkix.AlgorithmIdentifier{
			Algorithm:  OIDRSAEncryption,
			Parameters: asn1.NullRawValue,
		})
		return sigAlgDER, sig, err

	case *ecdsa.PrivateKey:
		h := hashFunc.New()
		h.Write(data)
		sum := h.Sum(nil)
		var sig []byte
		var err error
		if t.deterministic {
			sig, err = key.Sign(nil, sum, hashFunc) // RFC 6979
		} else {
			sig, err = ecdsa.SignASN1(rand.Reader, key, sum)
		}
		if err != nil {
			return nil, nil, err
		}
		sigOID := OIDECDSAWithSHA256
		switch hashFunc {
		case crypto.SHA384:
			sigOID = OIDECDSAWithSHA384
		case crypto.SHA512:
			sigOID = OIDECDSAWithSHA512
		}
		if opts.UseECPublicKeySigOID {
			sigOID = OIDECPublicKey
		}
		sigAlgDER, err := asn1.Marshal(pkix.AlgorithmIdentifier{Algorithm: sigOID})
		return sigAlgDER, sig, err

	case ed25519.PrivateKey:
		sig := ed25519.Sign(key, data)
		sigAlgDER, err := asn1.Marshal(pkix.AlgorithmIdentifier{Algorithm: OIDEd25519})
		return sigAlgDER, sig, err

	default:
		return nil, nil, errors.New("unsupported TSA key type")
	}
}

// WrapResponse は TimeStampToken を status=0 (granted) の TimeStampResp で包みます。
func WrapResponse(token []byte) []byte {
	statusVal, _ := asn1.Marshal(0)
	pkiStatusInfo := encodeDERTLV(0x30, statusVal)
	var body bytes.Buffer
	body.Write(pkiStatusInfo)
	body.Write(token)
	return encodeDERTLV(0x30, body.Bytes())
}

// WrapRejectionResponse は拒否応答 (status=2) の TimeStampResp を作ります。
func WrapRejectionResponse(status int, message string, failBit int) []byte {
	var infoBody bytes.Buffer
	stDER, _ := asn1.Marshal(status)
	infoBody.Write(stDER)
	if message != "" {
		msgDER, _ := asn1.Marshal([]string{message})
		infoBody.Write(msgDER)
	}
	if failBit >= 0 {
		byteLen := (failBit / 8) + 1
		bits := make([]byte, byteLen)
		bits[failBit/8] |= 1 << (7 - uint(failBit%8))
		bs := asn1.BitString{Bytes: bits, BitLength: failBit + 1}
		bsDER, _ := asn1.Marshal(bs)
		infoBody.Write(bsDER)
	}
	return encodeDERTLV(0x30, encodeDERTLV(0x30, infoBody.Bytes()))
}

type incomingReq struct {
	Version        int
	MessageImprint struct {
		HashAlgorithm pkix.AlgorithmIdentifier
		HashedMessage []byte
	}
	ReqPolicy asn1.ObjectIdentifier `asn1:"optional"`
	Nonce     *big.Int              `asn1:"optional"`
	CertReq   bool                  `asn1:"optional"`
}

// Handler は RFC 3161 HTTP リクエストを処理するテスト用 http.Handler を返します。
func (t *TSA) Handler(genTime func() time.Time) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var req incomingReq
		rest, err := asn1.Unmarshal(body, &req)
		if err != nil || len(rest) != 0 || len(req.MessageImprint.HashedMessage) != 32 {
			http.Error(w, "invalid TimeStampReq", http.StatusBadRequest)
			return
		}
		var digest [32]byte
		copy(digest[:], req.MessageImprint.HashedMessage)
		gt := time.Now().UTC()
		if genTime != nil {
			gt = genTime()
		}
		token, err := t.Issue(digest, IssueOptions{
			GenTime: gt,
			Nonce:   req.Nonce,
		})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/timestamp-reply")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(WrapResponse(token))
	})
}

func buildTSTInfo(imprintOID asn1.ObjectIdentifier, imprintDigest []byte, genTime time.Time, opts IssueOptions) ([]byte, error) {
	var body bytes.Buffer
	verDER, _ := asn1.Marshal(1)
	body.Write(verDER)
	polDER, _ := asn1.Marshal(OIDTestPolicy)
	body.Write(polDER)

	miDER, err := asn1.Marshal(struct {
		HashAlgorithm pkix.AlgorithmIdentifier
		HashedMessage []byte
	}{
		HashAlgorithm: pkix.AlgorithmIdentifier{Algorithm: imprintOID, Parameters: asn1.NullRawValue},
		HashedMessage: imprintDigest,
	})
	if err != nil {
		return nil, err
	}
	body.Write(miDER)

	serDER, _ := asn1.Marshal(big.NewInt(1001))
	body.Write(serDER)

	if opts.UseUTCTimeGenTime {
		utc := genTime.UTC().Format("060102150405Z")
		body.Write(encodeDERTLV(0x17, []byte(utc)))
	} else if opts.NonZGenTime != "" {
		body.Write(encodeDERTLV(0x18, []byte(opts.NonZGenTime)))
	} else {
		gt := genTime.UTC()
		var gtText string
		if gt.Nanosecond() == 0 {
			gtText = gt.Format("20060102150405Z")
		} else {
			gtText = fmt.Sprintf("%s.%03dZ", gt.Format("20060102150405"), gt.Nanosecond()/1e6)
		}
		body.Write(encodeDERTLV(0x18, []byte(gtText)))
	}

	if opts.HasAccuracy {
		var accBody bytes.Buffer
		secs := int64(opts.Accuracy / time.Second)
		rem := opts.Accuracy % time.Second
		millis := int64(rem / time.Millisecond)
		micros := int64((rem % time.Millisecond) / time.Microsecond)
		if secs > 0 {
			sDER, _ := asn1.Marshal(secs)
			accBody.Write(sDER)
		}
		if millis > 0 {
			mDER, _ := asn1.Marshal(millis)
			accBody.Write(encodeDERTLV(0x80, mDER[2:]))
		}
		if micros > 0 {
			uDER, _ := asn1.Marshal(micros)
			accBody.Write(encodeDERTLV(0x81, uDER[2:]))
		}
		body.Write(encodeDERTLV(0x30, accBody.Bytes()))
	}

	if opts.Nonce != nil {
		nDER, err := asn1.Marshal(opts.Nonce)
		if err != nil {
			return nil, err
		}
		body.Write(nDER)
	}

	return encodeDERTLV(0x30, body.Bytes()), nil
}

func buildAttribute(oid asn1.ObjectIdentifier, valDER []byte) []byte {
	oidDER, _ := asn1.Marshal(oid)
	var body bytes.Buffer
	body.Write(oidDER)
	body.Write(encodeDERTLV(0x31, valDER))
	return encodeDERTLV(0x30, body.Bytes())
}

func buildESSV1(cert *x509.Certificate, includeIssuerSerial, wrongIssuerSerial bool) ([]byte, error) {
	sum := sha1.Sum(cert.Raw)
	hashDER, _ := asn1.Marshal(sum[:])
	var essIDBody bytes.Buffer
	essIDBody.Write(hashDER)
	if includeIssuerSerial {
		isDER, err := buildIssuerSerial(cert, wrongIssuerSerial)
		if err != nil {
			return nil, err
		}
		essIDBody.Write(isDER)
	}
	essID := encodeDERTLV(0x30, essIDBody.Bytes())
	certsSeq := encodeDERTLV(0x30, essID)
	return encodeDERTLV(0x30, certsSeq), nil
}

func buildESSV2(cert *x509.Certificate, includeIssuerSerial, wrongIssuerSerial bool) ([]byte, error) {
	h := crypto.SHA256.New()
	h.Write(cert.Raw)
	hashDER, _ := asn1.Marshal(h.Sum(nil))
	var essIDBody bytes.Buffer
	essIDBody.Write(hashDER)
	if includeIssuerSerial {
		isDER, err := buildIssuerSerial(cert, wrongIssuerSerial)
		if err != nil {
			return nil, err
		}
		essIDBody.Write(isDER)
	}
	essID := encodeDERTLV(0x30, essIDBody.Bytes())
	certsSeq := encodeDERTLV(0x30, essID)
	return encodeDERTLV(0x30, certsSeq), nil
}

func buildIssuerSerial(cert *x509.Certificate, wrong bool) ([]byte, error) {
	serial := cert.SerialNumber
	if wrong {
		serial = new(big.Int).Add(serial, big.NewInt(1))
	}
	dirName := encodeDERTLV(0xA4, cert.RawIssuer)
	generalNames := encodeDERTLV(0x30, dirName)
	serialDER, err := asn1.Marshal(serial)
	if err != nil {
		return nil, err
	}
	var body bytes.Buffer
	body.Write(generalNames)
	body.Write(serialDER)
	return encodeDERTLV(0x30, body.Bytes()), nil
}

func hashFromOID(oid asn1.ObjectIdentifier) (crypto.Hash, error) {
	switch {
	case oid.Equal(OIDSHA1):
		return crypto.SHA1, nil
	case oid.Equal(OIDSHA256):
		return crypto.SHA256, nil
	case oid.Equal(OIDSHA384):
		return crypto.SHA384, nil
	case oid.Equal(OIDSHA512):
		return crypto.SHA512, nil
	default:
		return 0, errors.New("unsupported digest OID")
	}
}

// NewSelfContainedToken は自身のルート証明書までトークン内に含めた偽の TSA トークンを生成します。
func NewSelfContainedToken(tb interface{ Fatal(...any) }, digest [32]byte, genTime time.Time) []byte {
	tsa, err := NewTSA(TSAOptions{KeyType: KeyECDSAP256, SubjectCN: "Rogue Self-Contained TSA"})
	if err != nil {
		tb.Fatal(err)
	}
	tok, err := tsa.Issue(digest, IssueOptions{GenTime: genTime, IncludeRootCert: true})
	if err != nil {
		tb.Fatal(err)
	}
	return tok
}

func encodeDERLength(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	var buf []byte
	for v := n; v > 0; v >>= 8 {
		buf = append([]byte{byte(v & 0xff)}, buf...)
	}
	return append([]byte{0x80 | byte(len(buf))}, buf...)
}

func encodeDERTLV(tag byte, content []byte) []byte {
	length := encodeDERLength(len(content))
	out := make([]byte, 0, 1+len(length)+len(content))
	out = append(out, tag)
	out = append(out, length...)
	out = append(out, content...)
	return out
}
