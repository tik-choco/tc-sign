package agreement

import "fmt"

// 判定結果の status。
const (
	StatusFormed   = "formed"
	StatusPending  = "pending"
	StatusRejected = "rejected"
	StatusExpired  = "expired"
	StatusInvalid  = "invalid"
	StatusError    = "error"
)

// Error は仕様 §6.6 のエラーコードを持つ誤りです。Status は invalid(束・文書の不整合)か
// error(検証を完了できない)で、コードごとに仕様どおり決まります。
type Error struct {
	Code    string
	Message string
	Status  string
	// DecisionID は署名不一致などで対象の意思表示が分かるときだけ入ります。
	DecisionID string
}

func (e *Error) Error() string { return fmt.Sprintf("%s (%s)", e.Message, e.Code) }

// operationalCodes は判定を完了できないコード(status が error になる)です。それ以外は invalid です。
var operationalCodes = []string{
	"document-too-large",
	"resource-limit",
	"unsupported-type",
	"unsupported-version",
	"unsupported-critical-extension",
	"missing-content",
	"content-read-error",
	"invalid-signers",
	"invalid-policy",
	"crypto-error",
	"timestamp-unsupported",
}

// messageList は各コードの日本語の説明です。機械可読な値(コード)とは別です。
var messageList = [][2]string{
	{"invalid-json", "JSON の構文が正しくありません(BOM や末尾の余分な文字を含みます)"},
	{"invalid-utf8", "UTF-8 として正しくありません"},
	{"invalid-surrogate", "孤立したサロゲートが含まれています"},
	{"invalid-number", "数値は絶対値 2^53−1 以下の整数(-0・小数・指数表記は不可)にしてください"},
	{"duplicate-key", "同じキーが重複しています"},
	{"document-too-large", "文書が大きさの上限を超えています"},
	{"resource-limit", "件数・入れ子・長さの上限を超えています"},
	{"unsupported-type", "対応していない type です"},
	{"unsupported-version", "対応していない版です"},
	{"unsupported-critical-extension", "理解できない必須拡張(criticalExtensions)があります"},
	{"invalid-format", "必須項目・型・書式が正しくありません"},
	{"invalid-did", "DID が Ed25519 did:key として正しくありません"},
	{"invalid-time", "時刻が正しくありません"},
	{"duplicate-party", "当事者の DID が重複しています"},
	{"invalid-formation", "成立条件が正しくありません"},
	{"duplicate-subject", "対象の id が重複しています"},
	{"invalid-reference", "参照先が正しくありません"},
	{"agreement-id-mismatch", "合意 ID が提案の内容と一致しません"},
	{"decision-agreement-mismatch", "意思表示が別の提案に対する署名です"},
	{"party-unlisted", "当事者が提案に列挙されていません"},
	{"party-mismatch", "当事者と署名者・委任の対応が一致しません"},
	{"missing-signature", "署名がありません"},
	{"signature-mismatch", "署名が一致しません"},
	{"invalid-revocation", "失効文書が正しくありません"},
	{"attachment-target-mismatch", "添付の参照先が存在しません"},
	{"content-mismatch", "対象のバイト列が提案の size・sha256 と一致しません"},
	{"digest-collision", "同じ ID でバイト列が異なる証拠があります"},
	{"missing-content", "対象の実データが不足しています"},
	{"content-read-error", "対象の実データを読み込めません"},
	{"expect-mismatch", "期待した合意 ID・当事者と一致しません"},
	{"purpose-not-allowed", "許可されていない用途です"},
	{"invalid-signers", "署名者の一覧が正しくありません"},
	{"invalid-policy", "検証の設定が正しくありません"},
	{"crypto-error", "暗号処理を実行できません"},
	{"timestamp-unsupported", "時刻証明の検証に対応していません"},
	{"timestamp-invalid", "時刻証明を確認できません"},
	{"timestamp-required", "確認済みの時刻証明が必要です"},
	{"timestamp-time-conflict", "署名日時が時刻証明の時刻より 5 分を超えて後です"},
	{"future-signed-at", "署名日時が評価時刻より 5 分を超えて未来です"},
	{"invalid-grant", "添付された Grant では、当事者本人の意思表示と認められません"},
	{"missing-state", "Grant で意思表示するには、当事者の状態記録が必要です"},
	{"invalid-state", "状態記録が正しくありません"},
	{"signer-stopped", "当事者の状態記録により、この鍵の署名は認められません"},
	{"legacy-delegation", "旧形式の委任(用途の指定なし)による意思表示は認めません"},
	{"invalid-delegation", "委任が無効です"},
	{"delegation-not-allowed", "委任による意思表示は認めない設定です"},
	{"revoked-without-timestamp", "鍵が失効しており、失効前の署名であることを時刻証明で確認できません"},
	{"revoked-at-or-after", "失効時刻以降の署名です"},
	{"decision-after-deadline", "回答の期限を過ぎた意思表示です"},
	{"signer-root-required", "署名者の一覧で root の行が必要です"},
	{"signer-type-mismatch", "署名者の一覧で、この種類の署名が許可されていません"},
	{"signer-outside-period", "署名者の一覧の有効期間外です"},
	{"signer-unlisted", "署名者の一覧にありません"},
	{"extension-requirement-failed", "拡張の要件を満たしていません"},
	// 以下は注意(notice)のコードです。
	{"conflicting-decisions", "同じ当事者に同意と拒否・取り下げの両方があります(拒否・取り下げを優先しました)"},
	{"self-declared-time", "時刻は署名者の自己申告です(時刻証明で確認していません)"},
	{"identity-unchecked", "署名者の本人確認をしていません(--signers で確認できます)"},
	{"timestamp-late", "時刻証明が署名日時より 1 時間以上後に取得されています"},
	{"timestamp-token-rejected", "確認できない時刻証明を除外しました"},
	{"revocation-reported-by-other-root", "別の root による失効の情報があります"},
	{"supersedes-unchecked", "改訂元の提案を確認していません"},
	{"unknown-noncritical-extension", "解釈しない拡張があります(判定には使っていません)"},
	{"unverified-proof", "確認していない補助証拠があります(判定には使っていません)"},
	{"signer-period-self-declared", "署名者の一覧の有効期間は、自己申告の署名日時で判定しました"},
}

func newError(code string) *Error {
	status := StatusInvalid
	for _, operational := range operationalCodes {
		if operational == code {
			status = StatusError
		}
	}
	message := code
	for _, entry := range messageList {
		if entry[0] == code {
			message = entry[1]
		}
	}
	return &Error{Code: code, Message: message, Status: status}
}

// 内部では TS 参照実装と同じ順序で検査するため、失敗は panic で巻き戻し、
// 公開関数の境界で recover して *Error に戻します。
type abort struct{ err *Error }

func failWith(err *Error) { panic(abort{err}) }

func fail(code string) { failWith(newError(code)) }

func check(ok bool, code ...string) {
	if ok {
		return
	}
	if len(code) > 0 {
		fail(code[0])
	}
	fail("invalid-format")
}

// recoverError は公開関数の defer で呼び、abort を err に変換します。
func recoverError(err *error) {
	if r := recover(); r != nil {
		if a, ok := r.(abort); ok {
			*err = a.err
			return
		}
		panic(r)
	}
}

// AsError は err から *Error を取り出します。
func AsError(err error) (*Error, bool) {
	e, ok := err.(*Error)
	return e, ok
}

// Message はエラーコードの日本語の説明を返します。未知のコードはそのまま返します。
func Message(code string) string { return newError(code).Message }
