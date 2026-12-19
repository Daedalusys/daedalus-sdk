// Package pending defines the cross-repo wire contract for the third-tier human gate:
// the shapes of a pending item (AI writes, human reads) and an approval record (root
// writes, AI reads), plus their shared strict parsing, serialization rules, and validation.
//
// Why this package: when core and plugins each hold a copy, adding one field requires
// changing two places and nobody catches drift; argv fingerprint and id derivation are
// duplicated too. The single source of truth lives here and both repos import it.
//
// Parsing is always fail-closed. Pending items land in directories any local user can
// write, and approvals decide whether the machine acts; loose parsing leaves forging
// room for whoever writes the file — unknown keys, missing required fields, and trailing
// content after JSON are all bad files.
package pending

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/Daedalusys/daedalus-sdk/autonomy"
)

// Pending is the wire shape of a pending item (AI writes, human reads).
// Time fields use time.Time; on the wire they are RFC3339 strings: public surface stays
// typed, serialization goes through an internal wire struct normalized to UTC, same as grant.
//
// A pending item has no "requester" field: JSON is self-declared and anyone can write it;
// requester authority is the stat owner of the pending file, read from the filesystem by
// the root side writing the approval, never from this document.
type Pending struct {
	ID           string
	Kind         string
	Name         string
	DesiredState string
	Argv         []string
	Scope        string
	Reason       string
	CreatedAt    time.Time
	ExpiresAt    time.Time
}

// Approval is the wire shape of an approval record (root writes, AI reads).
type Approval struct {
	ID         string
	ArgvSHA256 string
	// RequestedByUID is "whose request this approval grants". The pointer is deliberate:
	// uid 0 is root itself, and using 0 for "unspecified" would make "approved for root"
	// and "no requester written" look the same while their decisions are opposite. A nil
	// (missing field) at parse time is always rejected — missing is not root.
	RequestedByUID *uint32
	// RequestedBy is display only (account names can change and be reused; uids cannot).
	RequestedBy string
	ApprovedBy  string
	ApprovedAt  time.Time
}

// wirePending is the JSON shape of a pending file: RFC3339 times for human review.
// Parse and MarshalJSON share it, so read and write have one source of truth.
type wirePending struct {
	ID           string   `json:"id"`
	Kind         string   `json:"kind"`
	Name         string   `json:"name"`
	DesiredState string   `json:"desired_state"`
	Argv         []string `json:"argv"`
	Scope        string   `json:"scope"`
	Reason       string   `json:"reason"`
	CreatedAt    string   `json:"created_at"`
	ExpiresAt    string   `json:"expires_at"`
}

// wireApproval is the JSON shape of an approval record. requested_by_uid has no
// omitempty: the key must always be present, and writing null is rejected by the reader
// just like omitting it, leaving no "omitted means root" loophole.
type wireApproval struct {
	ID             string  `json:"id"`
	ArgvSHA256     string  `json:"argv_sha256"`
	RequestedByUID *uint32 `json:"requested_by_uid"`
	RequestedBy    string  `json:"requested_by,omitempty"`
	ApprovedBy     string  `json:"approved_by"`
	ApprovedAt     string  `json:"approved_at"`
}

// ParsePending strictly parses a pending file.
//
// Missing fields / unknown keys / trailing tokens / non-executable argv / invalid or
// inverted times / bad scope shape / id failing the shape gate are all rejected. The
// pending directory is writable by local users, so loose parsing opens a forgery door.
func ParsePending(data []byte) (*Pending, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var w wirePending
	if err := dec.Decode(&w); err != nil {
		return nil, fmt.Errorf("pending: 解析待办失败: %w", err)
	}
	// Trailing content cannot be detected with dec.More(): it returns false for a
	// following ] or }, letting a trailing token slip through. Decode once more and
	// require io.EOF to know the JSON truly ended.
	if err := dec.Decode(new(json.RawMessage)); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("pending: 待办 JSON 之后有多余内容")
	}
	if err := ValidateID(w.ID); err != nil {
		return nil, fmt.Errorf("pending: %w", err)
	}
	if missing := missingPendingFields(w); len(missing) != 0 {
		return nil, fmt.Errorf("pending: 待办缺少必填字段 %v", missing)
	}
	// scope is the consumer-side tier decision artifact: a malformed shape means the pending item was tampered with or written wrong.
	if _, err := autonomy.ParseScope(w.Scope); err != nil {
		return nil, fmt.Errorf("pending: 待办 scope %q 非法: %w", w.Scope, err)
	}
	if len(w.Argv) == 0 {
		return nil, fmt.Errorf("pending: 待办 argv 为空(没有可执行的命令)")
	}
	if w.Argv[0] == "" {
		return nil, fmt.Errorf("pending: 待办 argv[0] 为空(没有可执行的程序)")
	}
	for i, arg := range w.Argv {
		if strings.IndexByte(arg, 0) >= 0 {
			return nil, fmt.Errorf("pending: 待办 argv[%d] 含 NUL 字节(指纹会产生歧义)", i)
		}
	}
	createdAt, err := parseTime(w.CreatedAt)
	if err != nil {
		return nil, fmt.Errorf("pending: 待办创建时间非法: %w", err)
	}
	expiresAt, err := parseTime(w.ExpiresAt)
	if err != nil {
		return nil, fmt.Errorf("pending: 待办到期时间非法: %w", err)
	}
	// Expiry not later than creation means "born dead": such an item must not enter the human review queue.
	if !expiresAt.After(createdAt) {
		return nil, fmt.Errorf("pending: 待办到期时间 %s 不晚于创建时间 %s", expiresAt, createdAt)
	}
	return &Pending{
		ID:           w.ID,
		Kind:         w.Kind,
		Name:         w.Name,
		DesiredState: w.DesiredState,
		Argv:         w.Argv,
		Scope:        w.Scope,
		Reason:       w.Reason,
		CreatedAt:    createdAt,
		ExpiresAt:    expiresAt,
	}, nil
}

// ParseApproval strictly parses an approval record.
//
// requested_by_uid must be present: the reader compares it with the executor; treating
// a missing value as root would make every "no requester written" record valid for
// root's agent.
func ParseApproval(data []byte) (*Approval, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var w wireApproval
	if err := dec.Decode(&w); err != nil {
		return nil, fmt.Errorf("pending: 解析批准失败: %w", err)
	}
	if err := dec.Decode(new(json.RawMessage)); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("pending: 批准 JSON 之后有多余内容")
	}
	if err := ValidateID(w.ID); err != nil {
		return nil, fmt.Errorf("pending: %w", err)
	}
	if missing := missingApprovalFields(w); len(missing) != 0 {
		return nil, fmt.Errorf("pending: 批准缺少必填字段 %v", missing)
	}
	if err := validateArgvSHA256(w.ArgvSHA256); err != nil {
		return nil, fmt.Errorf("pending: 批准 argv_sha256 非法: %w", err)
	}
	if w.RequestedByUID == nil {
		return nil, fmt.Errorf("pending: 批准缺少 requested_by_uid(缺失不等于 root;root 自己是请求者时写 0)")
	}
	approvedAt, err := parseTime(w.ApprovedAt)
	if err != nil {
		return nil, fmt.Errorf("pending: 批准时间非法: %w", err)
	}
	return &Approval{
		ID:             w.ID,
		ArgvSHA256:     w.ArgvSHA256,
		RequestedByUID: w.RequestedByUID,
		RequestedBy:    w.RequestedBy,
		ApprovedBy:     w.ApprovedBy,
		ApprovedAt:     approvedAt,
	}, nil
}

// MarshalJSON writes the pending file content: times are always UTC RFC3339, inverse of ParsePending.
func (p Pending) MarshalJSON() ([]byte, error) {
	w := wirePending{
		ID:           p.ID,
		Kind:         p.Kind,
		Name:         p.Name,
		DesiredState: p.DesiredState,
		Argv:         p.Argv,
		Scope:        p.Scope,
		Reason:       p.Reason,
		CreatedAt:    formatTime(p.CreatedAt),
		ExpiresAt:    formatTime(p.ExpiresAt),
	}
	data, err := json.Marshal(w)
	if err != nil {
		return nil, fmt.Errorf("pending: 序列化待办失败: %w", err)
	}
	return data, nil
}

// MarshalJSON writes the approval record content: times are always UTC RFC3339; requested_by is omitted when empty.
func (a Approval) MarshalJSON() ([]byte, error) {
	w := wireApproval{
		ID:             a.ID,
		ArgvSHA256:     a.ArgvSHA256,
		RequestedByUID: a.RequestedByUID,
		RequestedBy:    a.RequestedBy,
		ApprovedBy:     a.ApprovedBy,
		ApprovedAt:     formatTime(a.ApprovedAt),
	}
	data, err := json.Marshal(w)
	if err != nil {
		return nil, fmt.Errorf("pending: 序列化批准失败: %w", err)
	}
	return data, nil
}

// missingPendingFields collects missing required fields: listing all at once helps human triage more than failing one by one.
func missingPendingFields(w wirePending) []string {
	fields := []struct {
		name  string
		value string
	}{
		{"id", w.ID}, {"kind", w.Kind}, {"name", w.Name},
		{"desired_state", w.DesiredState}, {"scope", w.Scope},
		{"created_at", w.CreatedAt}, {"expires_at", w.ExpiresAt},
	}
	var missing []string
	for _, f := range fields {
		if f.value == "" {
			missing = append(missing, f.name)
		}
	}
	return missing
}

// missingApprovalFields collects missing required approval fields; requested_by_uid is checked separately (see ParseApproval).
func missingApprovalFields(w wireApproval) []string {
	fields := []struct {
		name  string
		value string
	}{
		{"id", w.ID}, {"argv_sha256", w.ArgvSHA256},
		{"approved_by", w.ApprovedBy}, {"approved_at", w.ApprovedAt},
	}
	var missing []string
	for _, f := range fields {
		if f.value == "" {
			missing = append(missing, f.name)
		}
	}
	return missing
}

// validateArgvSHA256 requires 64 lowercase hex characters: mixed case means the writer
// used a different implementation, and the consumer compares verbatim; letting it pass
// only surfaces the "fingerprint mismatch" at runtime.
func validateArgvSHA256(value string) error {
	if len(value) != 64 {
		return fmt.Errorf("需 64 位十六进制, 实得 %d 位", len(value))
	}
	for _, r := range value {
		switch {
		case r >= '0' && r <= '9':
		case r >= 'a' && r <= 'f':
		default:
			return fmt.Errorf("含非小写十六进制字符 %q", r)
		}
	}
	return nil
}

// parseTime parses an RFC3339 time and normalizes to UTC: internal comparisons always
// happen in UTC, so the same file with different timezone spellings reaches one answer.
func parseTime(value string) (time.Time, error) {
	if value == "" {
		return time.Time{}, fmt.Errorf("为空")
	}
	t, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return time.Time{}, fmt.Errorf("%q 非法: %w", value, err)
	}
	return t.UTC(), nil
}

// formatTime formats a time as UTC RFC3339.
func formatTime(t time.Time) string {
	return t.UTC().Format(time.RFC3339)
}
