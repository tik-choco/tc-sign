package agreement

import "encoding/json"

// ContentResult は対象ごとの実データの照合結果です(status: verified / missing / mismatch)。
type ContentResult struct {
	SubjectID string `json:"subjectId"`
	Status    string `json:"status"`
}

// Counts は票数です。
type Counts struct {
	Total      int `json:"total"`
	Accepted   int `json:"accepted"`
	Negative   int `json:"negative"`
	Unanswered int `json:"unanswered"`
}

// PartyResult は当事者ごとの有効票です(vote: accepted / negative / unanswered)。
// Negatives は reject / withdraw の区別です。
type PartyResult struct {
	DID         string   `json:"did"`
	Role        string   `json:"role"`
	Vote        string   `json:"vote"`
	DecisionIDs []string `json:"decisionIds"`
	Negatives   []string `json:"negatives"`
	Conflict    bool     `json:"conflict"`
}

// TimeReport は意思表示の判定時刻 t の出どころです(§6.2)。
// Source は self-declared / timestamp / none、Status は none / unverified / invalid / verified です。
type TimeReport struct {
	Source         string   `json:"source"`
	Status         string   `json:"status"`
	At             string   `json:"at,omitempty"`
	TokenDigest    string   `json:"tokenDigest,omitempty"`
	RejectedTokens []string `json:"rejectedTokens"`
}

// GrantReport は Grant の判定です。Valid は判定時刻 t が決まらないときは省略されます。
// Reason は認めなかった理由のコード(purpose、time、state-unavailable など)です。
type GrantReport struct {
	Valid  *bool  `json:"valid,omitempty"`
	Issuer string `json:"iss"`
	Reason string `json:"reason,omitempty"`
}

// DelegationReport は旧形式の委任の判定です。票には数えません。Valid は判定時刻 t が決まらないときは省略されます。
type DelegationReport struct {
	Valid *bool  `json:"valid,omitempty"`
	Root  string `json:"root"`
}

// IdentityReport はローカルの署名者一覧との照合結果です(公的な本人確認ではありません)。
type IdentityReport struct {
	Checked bool   `json:"checked"`
	Name    string `json:"name,omitempty"`
}

// RevocationNotice は別の root が出した失効の注意です。
type RevocationNotice struct {
	Issuer    string  `json:"issuer"`
	RevokedAt string  `json:"revokedAt"`
	Reason    *string `json:"reason,omitempty"`
}

// RevocationReport は適用された失効です。
type RevocationReport struct {
	Issuer           string  `json:"issuer"`
	RevokedAt        string  `json:"revokedAt"`
	Reason           *string `json:"reason,omitempty"`
	BeforeRevocation bool    `json:"beforeRevocation"`
}

// DecisionResult は意思表示ごとの判定です。Exclusions が空なら票として算入されます。
type DecisionResult struct {
	DecisionID string `json:"decisionId"`

	Decision string `json:"decision"`

	Party string `json:"party"`

	FromID string `json:"fromId"`

	SignatureValid bool `json:"signatureValid"`

	Eligible bool `json:"eligible"`

	Time TimeReport `json:"time"`

	Grant *GrantReport `json:"grant,omitempty"`

	Delegation *DelegationReport `json:"delegation,omitempty"`

	Identity IdentityReport `json:"identity"`

	Revocation *RevocationReport `json:"revocation,omitempty"`

	RevocationNotices []RevocationNotice `json:"revocationNotices"`

	Exclusions []string `json:"exclusions"`

	Notices []string `json:"notices"`
}

// Evaluation は判定を完了したときの結果です。
// MissingRequirements は all / threshold では不足人数(int)、roles では役割ごとの不足人数(map[string]int)です。
// TimeAssurance は none / self-declared / timestamp / mixed、IdentityAssurance は none / checked / unchecked / mixed です。
type Evaluation struct {
	AgreementID string `json:"agreementId"`

	EvaluatedAt string `json:"evaluatedAt"`

	// DeadlinePassed は now > expiresAt のときだけ true です。
	DeadlinePassed bool `json:"deadlinePassed"`

	Counts Counts `json:"counts"`

	RoleCounts map[string]Counts `json:"roleCounts"`

	Parties []PartyResult `json:"parties"`

	Decisions []DecisionResult `json:"decisions"`

	MissingRequirements any `json:"missingRequirements"`

	TimeAssurance string `json:"timeAssurance"`

	IdentityAssurance string `json:"identityAssurance"`

	Notices []string `json:"notices"`
}

// Result は検証結果です。JSON のキーは仕様 §6.6 の機械可読結果(TS 参照実装の出力)と同じです。
// 判定を完了できなかった(invalid / error)ときは Evaluation が nil で、Errors に理由のコードが入ります。
type Result struct {
	Status string

	Errors []string

	// DecisionID は署名不一致などの原因になった意思表示です。
	DecisionID string

	// Contents と ContentStatus は、内容の照合まで進んだときに入ります。
	Contents []ContentResult

	ContentStatus string

	*Evaluation
}

// Formed は合意が成立(formed)したかどうかを返します。
func (r *Result) Formed() bool { return r.Status == StatusFormed }

type failureView struct {
	Status string `json:"status"`

	Errors []string `json:"errors"`

	DecisionID string `json:"decisionId,omitempty"`

	Contents []ContentResult `json:"contents,omitempty"`

	ContentStatus string `json:"contentStatus,omitempty"`
}

type evaluatedView struct {
	Status string `json:"status"`

	*Evaluation

	Contents []ContentResult `json:"contents"`

	ContentStatus string `json:"contentStatus"`

	Errors []string `json:"errors"`
}

// MarshalJSON は §6.6 の形で出力します。配列は空でも [] で出力します。
func (r Result) MarshalJSON() ([]byte, error) {
	errorsList := r.Errors
	if errorsList == nil {
		errorsList = []string{}
	}
	if r.Evaluation == nil {
		view := failureView{Status: r.Status, Errors: errorsList, DecisionID: r.DecisionID}
		view.Contents = r.Contents
		view.ContentStatus = r.ContentStatus
		return json.Marshal(view)
	}
	contents := r.Contents
	if contents == nil {
		contents = []ContentResult{}
	}
	view := evaluatedView{Status: r.Status, Evaluation: r.Evaluation, Errors: errorsList}
	view.Contents = contents
	view.ContentStatus = r.ContentStatus
	return json.Marshal(view)
}
