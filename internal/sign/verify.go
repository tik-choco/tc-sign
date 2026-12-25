package sign

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"time"

	"github.com/tik-choco/tc-sign/internal/didkey"
	"github.com/tik-choco/tc-sign/internal/grant"
	"github.com/tik-choco/tc-sign/internal/jsoninput"
	"github.com/tik-choco/tc-sign/internal/stablejson"
	"github.com/tik-choco/tc-sign/internal/timestamp"
)

// OpenContent は対象ファイルの中身を開きます。署名ファイルの検査が通った後に 1 回だけ呼ばれます。
// recordedName は署名ファイルに記録されたファイル名、actualName は実際のファイル名です
// (表示と、署名時のファイル名との比較 File.NameMatches に使います)。
type OpenContent func(recordedName string) (r io.ReadCloser, actualName string, err error)

// Input は署名の検証に使う入力です。
type Input struct {
	Signature []byte      // 署名ファイルの中身(MaxSignatureSize まで)
	Content   OpenContent // 対象ファイル
	// ContentName は、実際のファイル名が先に分かっているとき(検証ページや、CLI で対象を指定したとき)に渡します。
	// 署名ファイルが無効で Content が呼ばれない場合も、File.NameMatches に反映します。
	ContentName string
	Options     VerifyOptions
	Progress    func(read int64) // 任意。読み込んだ累計バイト数を通知する
}

// Verify は署名ファイルと対象ファイルの中身を検証します。
func Verify(in Input) (Result, error) {
	return verify(in, func() ([]byte, error) {
		if len(in.Signature) > MaxSignatureSize {
			return nil, errors.New("署名ファイルは 1 MiB 以下にしてください")
		}
		return in.Signature, nil
	}, in.ContentName)
}

func verify(in Input, readSignature func() ([]byte, error), initialName string) (Result, error) {
	opts := in.Options
	initialStatus := timestamp.StatusNone
	if opts.Timestamp != nil {
		initialStatus = timestamp.StatusUnverified
	}
	result := Result{
		Identity: ResultIdentity{By: []string{}},
		Time: ResultTime{
			Source:    "self-declared",
			Timestamp: ResultTimestamp{Status: initialStatus},
		},
		Notices:                []string{},
		Errors:                 []string{},
		RevocationNotices:      []ResultRevocationNotice{},
		timestampRootsProvided: opts.TSARoots != nil,
	}
	if opts.SignerName != "" && opts.Signers == nil {
		return result, errors.New("--name は --signers と併せて指定してください")
	}
	signers, err := parseSigners(opts.Signers)
	if err != nil {
		return result, err
	}
	var revocations []revocationDocument
	for i, data := range opts.Revocations {
		document, err := parseRevocation(data)
		if err != nil {
			return result, fmt.Errorf("失効文書 %d: %w", i+1, err)
		}
		revocations = append(revocations, document)
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	var states grant.States
	for i, data := range opts.States {
		if _, _, err := states.Add(data, now); err != nil {
			return result, fmt.Errorf("状態記録 %d: %w", i+1, err)
		}
	}
	invalid := func(message string) (Result, error) {
		result.Errors = append(result.Errors, message)
		return result, nil
	}
	data, err := readSignature()
	if err != nil {
		return result, err
	}
	var wire map[string]any
	if jsoninput.ValidateSignature(data) != nil || json.Unmarshal(data, &wire) != nil || wire == nil {
		return invalid("署名ファイルの JSON が不正です")
	}
	kind, _ := wire["type"].(string)
	if kind != signatureType || wire["v"] != float64(1) {
		return invalid("署名ファイルの形式またはバージョンが不正です")
	}
	leaf, ok := wire["fromId"].(string)
	if !ok {
		return invalid("署名者の DID が不正です")
	}
	if _, err := didkey.ToPublicKey(leaf); err != nil {
		return invalid("署名者の DID が不正です")
	}
	result.Signer = verificationSigner{ID: leaf, Leaf: leaf}
	if _, ok := wire["signature"].(string); !ok {
		return invalid("署名がありません")
	}
	file, ok := wire["file"].(map[string]any)
	if !ok {
		return invalid("ファイル情報が不正です")
	}
	size, ok := file["size"].(float64)
	if !ok || size < 0 || math.Trunc(size) != size {
		return invalid("ファイルサイズが不正です")
	}
	digest, ok := file["sha256"].(string)
	if !ok || len(digest) != 64 {
		return invalid("SHA-256 が不正です")
	}
	if _, err := hex.DecodeString(digest); err != nil {
		return invalid("SHA-256 が不正です")
	}
	name, _ := file["name"].(string)
	result.File = verificationFile{Name: name, Size: size, SHA256: digest, NameMatches: initialName != "" && name == initialName}
	signedAt, ok := wire["signedAt"].(string)
	if !ok {
		return invalid("署名日時が不正です")
	}
	signedTime, err := time.Parse(time.RFC3339Nano, signedAt)
	if err != nil {
		return invalid("署名日時が不正です")
	}
	result.SignedAt = signedAt
	result.Time.At = FormatTime(signedTime)
	if comment, ok := wire["comment"].(string); ok {
		result.Comment = &comment
	}
	if err := verifyWire(wire); err != nil {
		return invalid("電子署名が一致しません")
	}
	canonical, err := stablejson.Marshal(wire)
	if err != nil {
		return result, err
	}
	sigDigest := sha256.Sum256(canonical)
	result.Time.Timestamp.Digest = hex.EncodeToString(sigDigest[:])

	if in.Content == nil {
		return result, errors.New("対象ファイルが指定されていません")
	}
	content, actualName, err := in.Content(name)
	if err == nil || actualName != "" {
		result.File.NameMatches = name == actualName
	}
	if err != nil {
		return result, err
	}
	if content == nil {
		return result, errors.New("対象ファイルを開けません")
	}
	actualSize, actualDigest, err := hashContent(content, int64(size), in.Progress)
	if err != nil {
		return result, err
	}
	if float64(actualSize) != size || !strings.EqualFold(actualDigest, digest) {
		return invalid("ファイルのサイズまたは SHA-256 が一致しません")
	}

	// 手順 5: 未来の signedAt は拒否(時刻証明の有無によらない)
	if signedTime.After(now.Add(timestamp.ClockSkew)) {
		return invalid("署名日時が現在時刻より 5 分を超えて未来です")
	}

	// 手順 6: 時刻証明の状態と判定時刻 t の決定
	judgeTime := signedTime
	switch {
	case opts.Timestamp == nil:
		result.Time.Timestamp.Status = timestamp.StatusNone
		result.Time.Source = "self-declared"
		result.Time.At = FormatTime(signedTime)
	case opts.TSARoots == nil:
		// 未確認のときはトークンを解析しない
		result.Time.Timestamp.Status = timestamp.StatusUnverified
		result.Time.Source = "self-declared"
		result.Time.At = FormatTime(signedTime)
	default:
		tsInfo, err := timestamp.Verify(opts.Timestamp, sigDigest, opts.TSARoots, now)
		if err != nil {
			result.Time.Timestamp.Status = timestamp.StatusUnverified
			return invalid(fmt.Sprintf("時刻証明の検証に失敗しました: %v", err))
		}
		result.Time.Timestamp.Status = timestamp.StatusVerified
		result.Time.Timestamp.GenTime = FormatTime(tsInfo.GenTime)
		if tsInfo.HasAccuracy {
			ms := tsInfo.Accuracy.Milliseconds()
			result.Time.Timestamp.AccuracyMs = &ms
		}
		result.Time.Timestamp.TSA = tsInfo.TSA
		result.Time.Source = "timestamp"
		judgeTime = tsInfo.GenTime
		result.Time.At = FormatTime(judgeTime)

		// 場合 C: signedAt が genTime + 5 分より後なら無効
		if signedTime.After(tsInfo.GenTime.Add(timestamp.ClockSkew)) {
			return invalid("署名日時が時刻証明の時刻より 5 分を超えて後です")
		}
		// 場合 D: signedAt が genTime より 1 時間以上前なら注意(無効にしない)
		if tsInfo.GenTime.Sub(signedTime) >= time.Hour {
			result.Notices = append(result.Notices, "署名日時が時刻証明の時刻より 1 時間以上前です(後から取得された時刻証明の可能性があります)")
		}
	}
	if opts.RequireTimestamp && result.Time.Timestamp.Status != timestamp.StatusVerified {
		return invalid("確認済みの時刻証明が必要です")
	}

	// 手順 7: 本人の端末による署名かを、判定時刻 t で調べる。
	timeProven := result.Time.Timestamp.Status == timestamp.StatusVerified
	claimedRoot, refusal := "", ""
	attached, hasGrant := wire["grant"]
	delegation, hasDelegation := wire["delegation"]
	if hasGrant {
		result.Grant = &ResultGrant{}
		raw, err := stablejson.Marshal(attached)
		if err != nil {
			return result, err
		}
		if info, err := grant.Parse(raw); err == nil {
			claimedRoot = info.Issuer
			result.Grant = resultGrant(info)
		}
		_, reason := grant.Verify(raw, grant.Request{At: judgeTime, TimeProven: timeProven, Holder: leaf, Verifier: opts.Verifier, Use: grant.FileSign, Resource: "*"}, &states)
		unchecked := states.CheckRecent(claimedRoot, now)
		if reason == "" && opts.RequireState {
			reason = unchecked
		}
		if reason == "" {
			result.Grant.Valid = true
			result.Signer = verificationSigner{ID: claimedRoot, Root: claimedRoot, Leaf: leaf, Delegated: true}
			if unchecked != "" {
				result.Notices = append(result.Notices, "発行者の状態記録がないか、24 時間より古いため、最新の失効は確認していません(--state で指定できます)")
			}
		} else {
			result.Grant.Reason = reason
			refusal = grantRefusal(reason)
		}
	}
	if hasDelegation {
		result.Delegation = &verificationDelegation{Legacy: true}
		if object, ok := delegation.(map[string]any); ok {
			if !hasGrant {
				claimedRoot, _ = object["root"].(string)
			}
			result.Delegation.Iat, _ = object["iat"].(string)
			result.Delegation.Exp, _ = object["exp"].(string)
		}
		switch {
		case hasGrant:
			refusal = "添付された Grant では、本人のファイル署名と認められません: 旧形式の委任が同時に添付されています"
			result.Grant.Valid = false
			result.Signer = verificationSigner{ID: leaf, Leaf: leaf}
		case !opts.AllowLegacyDelegation:
			refusal = "旧形式の委任(用途の指定なし)による署名は認めません。過去に署名したファイルを確かめるときだけ --allow-legacy-delegation を指定してください"
		default:
			result.Notices = append(result.Notices, "旧形式の委任(用途の指定なし)が付いた署名です。Grant で確かめたものではありません")
			if VerifyDelegation(delegation, judgeTime, leaf) == nil {
				result.Delegation.Valid = true
				result.Signer = verificationSigner{ID: claimedRoot, Root: claimedRoot, Leaf: leaf, Delegated: true}
			}
			if reason := states.Stopped(claimedRoot, leaf, judgeTime, timeProven); reason != "" {
				refusal = stoppedRefusal(reason)
			}
		}
	}
	if reason := states.Stopped(leaf, "", judgeTime, timeProven); reason != "" && !hasGrant && !hasDelegation {
		refusal = stoppedRefusal(reason)
	}
	// 手順 8: 添付が無効でも、署名ファイルに記載された root の失効を適用する。
	applyRevocations(&result, revocations, claimedRoot, leaf, judgeTime)
	if result.Revocation != nil && !result.Revocation.BeforeRevocation {
		if !timeProven {
			return invalid("確認済みの時刻証明がなく、失効前の署名であることを確認できません")
		}
		return invalid("時刻証明の時刻が失効時刻以降です")
	}

	// 本人の鍵だけを認める指定。添付が無効でも、署名した鍵の直接署名には格下げしない(合意の DirectOnly と同じ)。
	if opts.DirectOnly && (hasGrant || hasDelegation) {
		return invalid("委任による署名は認めない設定です")
	}
	if refusal != "" {
		return invalid(refusal)
	}

	// 手順 9: --expect
	if opts.Expect != "" && opts.Expect != result.Signer.ID && opts.Expect != leaf {
		return invalid("期待する DID と署名者が一致しません")
	}

	// 手順 10: 一覧を判定時刻 t で照合する。
	if opts.Signers != nil {
		matched, periodChecked, reasons := matchSigner(signers, leaf, result.Signer.Root, kind, opts.SignerName, judgeTime)
		if periodChecked && result.Time.Source == "self-declared" {
			result.Notices = append(result.Notices, "署名者の一覧の有効期間は、署名者が自己申告した署名日時で判定しました")
		}
		if matched == nil {
			result.Errors = append(result.Errors, reasons...)
			return result, nil
		}
		result.Signer.Name = matched.name
		result.Signer.nameDID = matched.did
		result.Identity.By = append(result.Identity.By, "signers")
	}
	if opts.Expect != "" {
		result.Identity.By = append(result.Identity.By, "expect")
	}
	result.Identity.Checked = len(result.Identity.By) != 0
	result.Valid = true
	return result, nil
}

func hashContent(r io.ReadCloser, recordedSize int64, progress func(int64)) (int64, string, error) {
	defer r.Close()
	h := sha256.New()
	buf := make([]byte, 1<<20)
	var read int64
	for {
		n, err := r.Read(buf)
		read += int64(n)
		if n > 0 && progress != nil {
			progress(read)
		}
		if err != nil && err != io.EOF {
			return 0, "", fmt.Errorf("ファイルを読み込めません: %w", err)
		}
		if read > recordedSize {
			return read, "", nil
		}
		h.Write(buf[:n])
		if err == io.EOF {
			return read, hex.EncodeToString(h.Sum(nil)), nil
		}
	}
}
