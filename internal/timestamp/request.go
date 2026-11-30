package timestamp

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
)

type timeStampReq struct {
	Version        int
	MessageImprint messageImprint
	Nonce          *big.Int `asn1:"optional"`
	CertReq        bool     `asn1:"optional"`
}

type messageImprint struct {
	HashAlgorithm pkix.AlgorithmIdentifier
	HashedMessage []byte
}

type timeStampResp struct {
	Status         pkiStatusInfo
	TimeStampToken asn1.RawValue `asn1:"optional"`
}

type pkiStatusInfo struct {
	Status       int
	StatusString []string       `asn1:"optional,utf8"`
	FailInfo     asn1.BitString `asn1:"optional"`
}

// Request は RFC 3161 のタイムスタンプ要求を TSA へ送信し、TimeStampToken の DER を返します。
func Request(ctx context.Context, client *http.Client, rawURL string, digest [32]byte) ([]byte, error) {
	parsedURL, err := url.Parse(rawURL)
	if err != nil || parsedURL.Host == "" || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") {
		return nil, errors.New("TSA の URL は http:// または https:// で指定してください")
	}

	var nonceBytes [8]byte
	if _, err := rand.Read(nonceBytes[:]); err != nil {
		return nil, fmt.Errorf("nonce を生成できません: %w", err)
	}
	nonce := new(big.Int).SetBytes(nonceBytes[:])

	reqASN1 := timeStampReq{
		Version: 1,
		MessageImprint: messageImprint{
			HashAlgorithm: pkix.AlgorithmIdentifier{
				Algorithm:  oidSHA256,
				Parameters: asn1.NullRawValue,
			},
			HashedMessage: digest[:],
		},
		Nonce:   nonce,
		CertReq: true,
	}
	reqDER, err := asn1.Marshal(reqASN1)
	if err != nil {
		return nil, fmt.Errorf("タイムスタンプ要求を符号化できません: %w", err)
	}

	var httpClient http.Client
	if client != nil {
		httpClient = *client
	}
	if httpClient.Timeout == 0 {
		httpClient.Timeout = DefaultTimeout
	}
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, bytes.NewReader(reqDER))
	if err != nil {
		return nil, fmt.Errorf("タイムスタンプ要求を作成できません: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/timestamp-query")

	httpResp, err := httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("TSA への接続に失敗しました: %w", err)
	}
	defer httpResp.Body.Close()

	if httpResp.StatusCode < 200 || httpResp.StatusCode >= 300 {
		return nil, fmt.Errorf("TSA がエラー応答を返しました(HTTP %d)", httpResp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(httpResp.Body, MaxTokenSize+1))
	if err != nil {
		return nil, fmt.Errorf("TSA からの応答を読み込めません: %w", err)
	}
	if len(body) > MaxTokenSize {
		return nil, errors.New("TSA からの応答が 64 KiB を超えています")
	}

	var resp timeStampResp
	rest, err := asn1.Unmarshal(body, &resp)
	if err != nil || len(rest) != 0 {
		return nil, errors.New("TSA からの応答(TimeStampResp)を解析できません")
	}
	if resp.Status.Status != 0 && resp.Status.Status != 1 {
		return nil, formatStatusError(resp.Status)
	}
	if len(resp.TimeStampToken.FullBytes) == 0 {
		return nil, errors.New("TSA からの応答に TimeStampToken が含まれていません")
	}

	token := append([]byte(nil), resp.TimeStampToken.FullBytes...)
	tst, err := extractTSTInfo(token)
	if err != nil {
		return nil, fmt.Errorf("TSA の応答の TSTInfo を解析できません: %w", err)
	}
	if tst.Nonce == nil || tst.Nonce.Cmp(nonce) != 0 {
		return nil, errors.New("TSA の応答の nonce が要求と一致しません")
	}
	return token, nil
}

func formatStatusError(info pkiStatusInfo) error {
	var parts []string
	parts = append(parts, fmt.Sprintf("status=%d", info.Status))
	if len(info.StatusString) > 0 {
		parts = append(parts, strings.Join(info.StatusString, "; "))
	}
	if fail := formatFailInfo(info.FailInfo); fail != "" {
		parts = append(parts, "failInfo="+fail)
	}
	return fmt.Errorf("TSA がタイムスタンプを拒否しました(%s)", strings.Join(parts, ", "))
}

func formatFailInfo(bits asn1.BitString) string {
	names := map[int]string{
		0:  "badAlg",
		2:  "badRequest",
		5:  "badDataFormat",
		14: "timeNotAvailable",
		15: "unacceptedPolicy",
		16: "unacceptedExtension",
		17: "addInfoNotAvailable",
		25: "systemFailure",
	}
	var active []string
	for i := 0; i < bits.BitLength; i++ {
		if bits.At(i) != 0 {
			if name, ok := names[i]; ok {
				active = append(active, name)
			} else {
				active = append(active, fmt.Sprintf("bit(%d)", i))
			}
		}
	}
	return strings.Join(active, "|")
}
