// Package grant implements the grant data shape, signer authorization decisions,
// and usage accounting.
//
// Validation authority lives entirely on the consumer side: signer identity comes
// from the file owner uid, and issued_by in JSON is only a hint; scope, expiry,
// and use counts are re-evaluated against the signer list and global hard caps,
// so forged fields or dropping in a file without the signing command have no
// effect. Dependency direction is one-way: this package depends on autonomy,
// while autonomy does not know about this package.
package grant

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
	"time"

	"github.com/Daedalusys/daedalus-sdk/autonomy"
)

const (
	// GlobalMaxTTL is the global hard cap on grant lifetime: prevents signing a near-permanent grant.
	GlobalMaxTTL = 24 * time.Hour
	// GlobalMaxUses is the global hard cap on how many times one grant may be used.
	GlobalMaxUses = 10
)

// Grant is a grant: one-shot authorization for a set of scopes.
// IssuedBy is only a hint; authoritative identity comes from the caller-supplied owner uid/name.
// Reading a grant file must go through Parse (strict validation and time normalization), not
// json.Unmarshal: the latter silently produces a hollow struct with zero-valued fields.
type Grant struct {
	ID        string
	Scope     []string
	IssuedBy  string
	IssuedAt  time.Time
	ExpiresAt time.Time
	MaxUses   int
	Note      string
	// ForUID is the authoritative "who may use this grant" field (executor uid).
	// nil = unspecified. A pointer rather than uint32 because uid 0 is root itself:
	// using 0 for both "unspecified" and "root" would make the two grants look the
	// same while their decisions are opposite.
	//
	// It is honored only when the grant file owner is **root**: root-owned files
	// cannot be changed by others, so claims written by root are trustworthy; when
	// the owner is not root this field is always ignored (see BindExecutor).
	ForUID *uint32
	// ForUser is the account name matching ForUID; display only (so humans can read the file).
	// Decisions always use ForUID: account names can change and be reused, uids cannot.
	ForUser string
}

// wireGrant is the JSON shape of a grant file: times use RFC3339 strings for
// human review. Parse and MarshalJSON share it, so read and write use one source of truth.
type wireGrant struct {
	ID        string   `json:"id"`
	Scope     []string `json:"scope"`
	IssuedBy  string   `json:"issued_by"`
	IssuedAt  string   `json:"issued_at"`
	ExpiresAt string   `json:"expires_at"`
	MaxUses   int      `json:"max_uses"`
	Note      string   `json:"note"`
	ForUID    *uint32  `json:"for_uid,omitempty"`
	ForUser   string   `json:"for_user,omitempty"`
}

// Parse decodes grant file content. Missing fields, invalid times, invalid scopes,
// and unknown keys are all rejected: a grant file is an authorization credential,
// and loose parsing leaves forging room for whoever can write the file.
func Parse(data []byte) (*Grant, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var w wireGrant
	if err := dec.Decode(&w); err != nil {
		return nil, fmt.Errorf("grant: 解析条子失败: %w", err)
	}
	// Trailing content cannot be detected with dec.More(): it returns false for a
	// following ] or }, letting a trailing token slip through. Decode once more and
	// require io.EOF to know the JSON truly ended.
	if err := dec.Decode(new(json.RawMessage)); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("grant: 条子 JSON 之后有多余内容")
	}
	if err := validateID(w.ID); err != nil {
		return nil, fmt.Errorf("grant: 条子 id 非法: %w", err)
	}
	if len(w.Scope) == 0 {
		return nil, fmt.Errorf("grant: 条子范围为空")
	}
	for _, raw := range w.Scope {
		sc, err := autonomy.ParseScope(raw)
		if err != nil {
			return nil, fmt.Errorf("grant: 条子范围 %q 非法: %w", raw, err)
		}
		// A target segment is a glob pattern: a malformed one would silently fail to match on the consumer side, so reject it at parse time.
		if _, err := path.Match(sc.Target, ""); err != nil {
			return nil, fmt.Errorf("grant: 条子范围 %q 的目标通配非法: %w", raw, err)
		}
	}
	issuedAt, err := parseTime(w.IssuedAt)
	if err != nil {
		return nil, fmt.Errorf("grant: 条子签发时间非法: %w", err)
	}
	expiresAt, err := parseTime(w.ExpiresAt)
	if err != nil {
		return nil, fmt.Errorf("grant: 条子到期时间非法: %w", err)
	}
	if !expiresAt.After(issuedAt) {
		return nil, fmt.Errorf("grant: 条子到期时间 %s 不晚于签发时间 %s", expiresAt, issuedAt)
	}
	if w.MaxUses <= 0 {
		return nil, fmt.Errorf("grant: 条子次数 %d 非法(至少 1 次)", w.MaxUses)
	}
	if err := validateBinding(w.ForUID, w.ForUser); err != nil {
		return nil, fmt.Errorf("grant: 条子绑定字段非法: %w", err)
	}
	return &Grant{
		ID:        w.ID,
		Scope:     w.Scope,
		IssuedBy:  w.IssuedBy,
		IssuedAt:  issuedAt,
		ExpiresAt: expiresAt,
		MaxUses:   w.MaxUses,
		Note:      w.Note,
		ForUID:    w.ForUID,
		ForUser:   w.ForUser,
	}, nil
}

// validateBinding checks the two "who may use this grant" fields: both set, or both empty.
// Setting only for_user decouples "who it names" from "who may use it" (a human sees
// alice while the decision treats it as unbound), so reject that shape instead of guessing.
func validateBinding(forUID *uint32, forUser string) error {
	if forUID == nil && forUser == "" {
		return nil
	}
	if forUID == nil {
		return fmt.Errorf("for_user 非空时必须同时写 for_uid(uid 0 是 root,不能当作「未指定」)")
	}
	if forUser == "" {
		return fmt.Errorf("for_uid 非空时必须同时写 for_user")
	}
	return validateForUser(forUser)
}

// validateForUser checks for_user: it feeds the "who may use this grant" decision, so its
// shape must be narrow. Only common username shapes are allowed (alphanumerics and a few
// symbols); path separators, control characters, and the empty string are rejected.
func validateForUser(name string) error {
	if name == "" {
		return nil
	}
	if len(name) > 64 {
		return fmt.Errorf("用户名过长(最多 64 字节): %q", name)
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '-', r == '_', r == '.', r == '@':
		default:
			return fmt.Errorf("用户名含非法字符 %q", r)
		}
	}
	return nil
}

// MarshalJSON writes the grant file content: times are always UTC RFC3339, the inverse of Parse.
func (g Grant) MarshalJSON() ([]byte, error) {
	w := wireGrant{
		ID:        g.ID,
		Scope:     g.Scope,
		IssuedBy:  g.IssuedBy,
		IssuedAt:  formatTime(g.IssuedAt),
		ExpiresAt: formatTime(g.ExpiresAt),
		MaxUses:   g.MaxUses,
		Note:      g.Note,
		ForUID:    g.ForUID,
		ForUser:   g.ForUser,
	}
	data, err := json.Marshal(w)
	if err != nil {
		return nil, fmt.Errorf("grant: 序列化条子失败: %w", err)
	}
	return data, nil
}

// Covers reports whether the grant covers the given scope: any scope entry matching
// segment by segment counts. If an entry cannot be parsed the whole grant is void
// (fail-closed); bad entries must not be silently skipped.
func (g *Grant) Covers(s autonomy.Scope) bool {
	scopes, err := g.parsedScopes()
	if err != nil {
		return false
	}
	for _, sc := range scopes {
		if sc.Matches(s) {
			return true
		}
	}
	return false
}

// Expired reports whether the grant has expired: the expiry instant itself counts as expired.
func (g *Grant) Expired(now time.Time) bool {
	if g == nil {
		return true
	}
	return !g.ExpiresAt.After(now)
}

// Authorize decides whether a grant may be consumed: whether the signer is valid and
// whether scope / expiry / use count are within their limits.
//
// Authoritative identity is the caller-supplied owner uid and name (the file owner);
// the grant's self-declared issued_by is never consulted.
// Gate order: grant validity → global hard caps → expiry → dangerous list → root
// bypass → signer gate. Global caps, expiry, and the dangerous list deliberately come
// before the root bypass: they constrain the grant and target themselves, not "who
// signed it", so root cannot use its identity to bypass them (dangerous objects must
// have no autonomous grant at all).
func Authorize(cfg *autonomy.Config, g *Grant, ownerUID uint32, ownerName string, now time.Time) error {
	if g == nil {
		return fmt.Errorf("grant: 条子为空")
	}
	scopes, err := g.parsedScopes()
	if err != nil {
		return fmt.Errorf("grant: %w", err)
	}
	if g.MaxUses <= 0 {
		return fmt.Errorf("grant: 条子次数 %d 非法(至少 1 次)", g.MaxUses)
	}
	if g.MaxUses > GlobalMaxUses {
		return fmt.Errorf("grant: 条子次数 %d 超过全局上限 %d", g.MaxUses, GlobalMaxUses)
	}
	if !g.ExpiresAt.After(now) {
		return fmt.Errorf("grant: 条子已过期(expires_at=%s, now=%s)", formatTime(g.ExpiresAt), formatTime(now))
	}
	ttl := g.ExpiresAt.Sub(now)
	if ttl > GlobalMaxTTL {
		return fmt.Errorf("grant: 条子有效期 %s 超过全局上限 %s", ttl, GlobalMaxTTL)
	}
	// Dangerous objects must not have autonomous grants, root included, so this gate precedes the root bypass.
	if err := checkDangerous(cfg, scopes); err != nil {
		return err
	}
	if ownerUID == 0 {
		return nil
	}
	if deniedSigner(cfg, ownerName) {
		return fmt.Errorf("grant: 无权签发:用户 %q 在禁用签发者名单内", ownerName)
	}
	signer, err := findSigner(cfg, ownerName)
	if err != nil {
		return err
	}
	// A cap of 0 can only come from programmatically constructed config (required at
	// load time): reject fail-closed, never read "missing field" as "unlimited".
	if signer.MaxTTL <= 0 {
		return fmt.Errorf("grant: 签发者 %q 的 max_ttl 未配置,拒绝授权", ownerName)
	}
	if signer.MaxUses <= 0 {
		return fmt.Errorf("grant: 签发者 %q 的 max_uses 未配置,拒绝授权", ownerName)
	}
	for _, sc := range scopes {
		if !coveredBy(signer.MaxScope, sc) {
			return fmt.Errorf("grant: 条子范围 %q 超出授权范围:签发者 %q 的 max_scope 未覆盖", sc.String(), ownerName)
		}
	}
	if ttl > signer.MaxTTL {
		return fmt.Errorf("grant: 条子有效期 %s 超过签发者 %q 的上限 %s", ttl, ownerName, signer.MaxTTL)
	}
	if g.MaxUses > signer.MaxUses {
		return fmt.Errorf("grant: 条子次数 %d 超过签发者 %q 的上限 %d", g.MaxUses, ownerName, signer.MaxUses)
	}
	return nil
}

// BindExecutor decides whether this grant may be used by this executor.
//
// The signer is the file owner; the executor is the identity actually running on the
// consumer side (the agent process user). The two must stay separate: a grant not
// bound to an executor is a **node-level pass** — any local user's agent could use
// it, while the action runs in the **user's** own domain, so what the human approved
// and what actually happens would not line up.
//
// Only two things are trusted: the file owner (from stat, unforgeable) and for_uid
// in the grant. Other self-declared JSON fields are ignored.
//
//	owner == executor               → own grant for own use
//	owner == root and for_uid match → root signed it for you
//	owner == root and unbound       → reject (root must name the user; root itself too)
//	owner != root and for_uid set   → reject (non-root owner can rewrite the file, so the claim is void)
//	otherwise                       → reject (grant belongs to someone else)
//
// for_uid is honored only when the owner is **root**: a non-root owner can rewrite
// its own grant file at any time, so that claim only speaks for the owner, not for
// "who this grant is for". Conversely, root-owned files cannot be changed by others,
// so for_uid written by root is trustworthy.
//
// for_uid is more reliable than an account name: accounts can be renamed, deleted,
// and their names reused; uids cannot. uid 0 is root itself, not "unspecified" —
// unspecified is expressed as nil, never faked with 0.
func BindExecutor(g *Grant, ownerUID uint32, ownerName string, executorUID uint32, executorName string) error {
	if g == nil {
		return fmt.Errorf("grant: 条子为空")
	}
	if ownerUID != 0 && g.ForUID != nil {
		return fmt.Errorf("grant: 非 root 属主(%q)的条子不能指定执行者;绑定使用者只能由 root 签", ownerName)
	}
	if ownerUID == 0 {
		// A root-signed grant must name its user: one without a name is a node-level pass anyone can use.
		if g.ForUID == nil {
			return fmt.Errorf("grant: root 签的条子必须写明给谁(for_user),否则任何人都能拿去用")
		}
		if *g.ForUID != executorUID {
			return fmt.Errorf("grant: 这张条子是给 %q(uid=%d)的,不是给 %q(uid=%d)的", g.ForUser, *g.ForUID, executorName, executorUID)
		}
		return nil
	}
	if ownerUID != executorUID {
		return fmt.Errorf("grant: 条子属于 %q,不能给 %q 用", ownerName, executorName)
	}
	return nil
}

// BoundExecutorUID returns the only legal executor uid for this grant (used by
// `grant list` to pick the right ledger). bound=false means the grant has no legal
// executor under the current owner (root signed without naming anyone, or a non-root
// owner declared for_uid). It shares the binding half of BindExecutor and is pinned
// by a consistency test — deriving it twice would drift, and drift is a privilege-escalation hole.
func BoundExecutorUID(g *Grant, ownerUID uint32) (uid uint32, bound bool) {
	if g == nil {
		return 0, false
	}
	if ownerUID != 0 {
		if g.ForUID != nil {
			return 0, false
		}
		return ownerUID, true
	}
	if g.ForUID == nil {
		return 0, false
	}
	return *g.ForUID, true
}

// parsedScopes parses all scopes in the grant; any bad entry voids the whole grant.
func (g *Grant) parsedScopes() ([]autonomy.Scope, error) {
	if g == nil {
		return nil, fmt.Errorf("条子为空")
	}
	if len(g.Scope) == 0 {
		return nil, fmt.Errorf("条子范围为空")
	}
	out := make([]autonomy.Scope, 0, len(g.Scope))
	for _, raw := range g.Scope {
		sc, err := autonomy.ParseScope(raw)
		if err != nil {
			return nil, fmt.Errorf("条子范围 %q 非法: %w", raw, err)
		}
		out = append(out, sc)
	}
	return out, nil
}

// checkDangerous reports whether any grant scope hits the dangerous list.
// Matching reuses autonomy's public decision entry: Classify's first gate is the
// dangerous list and higher-risk attributes do not participate here, so Reason==deny
// is equivalent to a list hit. No second matcher is written in this package, to
// avoid semantic drift between two copies.
func checkDangerous(cfg *autonomy.Config, scopes []autonomy.Scope) error {
	for _, sc := range scopes {
		// Attributes domain must be set explicitly (contract: only the literal "user" is
		// the user domain); use user here. The dangerous list only inspects scope; the
		// other attribute fields are irrelevant.
		d := cfg.Classify(sc, autonomy.Attributes{Domain: "user", Known: true})
		if d.Reason == autonomy.ReasonDeny {
			return fmt.Errorf("grant: 条子范围 %q 命中危险名单,拒绝授权", sc.String())
		}
	}
	return nil
}

// coveredBy reports whether the grant scope falls within the signer's max_scope.
// max_scope entries are parsed as strict scopes; unparseable entries count as "not
// covered" (fail-closed).
func coveredBy(maxScope []string, sc autonomy.Scope) bool {
	for _, raw := range maxScope {
		pat, err := autonomy.ParseScope(raw)
		if err != nil {
			continue
		}
		if pat.Matches(sc) {
			return true
		}
	}
	return false
}

// deniedSigner reports whether the user is on the disabled-signer list.
func deniedSigner(cfg *autonomy.Config, name string) bool {
	if cfg == nil {
		return false
	}
	for _, denied := range cfg.DenySigners {
		if denied == name {
			return true
		}
	}
	return false
}

// findSigner looks up the signer: absent = not allowed to sign; duplicate names =
// invalid config. Never pick one among duplicates: picking the first would make a
// later tightening entry silently ineffective (stricter config, looser behavior).
func findSigner(cfg *autonomy.Config, name string) (autonomy.Signer, error) {
	if cfg == nil {
		return autonomy.Signer{}, fmt.Errorf("grant: 无权签发:用户 %q 不在签发者名单内", name)
	}
	var found autonomy.Signer
	matches := 0
	for _, signer := range cfg.Signers {
		if signer.User == name {
			matches++
			found = signer
		}
	}
	switch {
	case matches == 0:
		return autonomy.Signer{}, fmt.Errorf("grant: 无权签发:用户 %q 不在签发者名单内", name)
	case matches > 1:
		return autonomy.Signer{}, fmt.Errorf("grant: 配置非法:签发者名单里用户 %q 重复出现 %d 次,拒绝授权", name, matches)
	}
	return found, nil
}

// validateID checks the grant id: it is used as a file name, so path separators,
// control characters, and relative path markers are forbidden; one escape writes outside the dir.
func validateID(id string) error {
	if id == "" {
		return fmt.Errorf("为空")
	}
	if len(id) > 128 {
		return fmt.Errorf("过长(最多 128 字节)")
	}
	if id == "." || id == ".." {
		return fmt.Errorf("不得是相对路径记号")
	}
	if strings.ContainsAny(id, "/\\\x00") {
		return fmt.Errorf("不得含路径分隔符")
	}
	for _, r := range id {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("不得含控制字符")
		}
	}
	return nil
}

// parseTime parses an RFC3339 time and normalizes it to UTC.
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
