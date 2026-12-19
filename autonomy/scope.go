// Package autonomy defines the tier table for controlled-change channels of
// external AI agents: scope addressing, three-tier classification and strict
// loading of the tier table file.
//
// Classification is a pure function: the caller supplies both the scope and
// object attributes, and this package neither queries the system nor writes
// files, so the same input always yields the same tier (reproducible audits).
package autonomy

import (
	"fmt"
	"path"
	"strings"
)

// Closed vocabularies: unknown runtimes or actions are rejected ("if not recognized, do not act"); adding one requires updating factory presets too.
var (
	runtimeVocabulary = []string{"systemd", "sysvinit", "podman", "docker", "flatpak", "snap"}
	actionVocabulary  = []string{"start", "stop", "restart", "enable", "disable", "remove", "update", "install"}
	domainVocabulary  = []string{"user", "system"}
)

// Scope addresses one controlled change: runtime (with an optional domain) + action + target.
type Scope struct {
	Runtime string
	Domain  string
	Action  string
	Target  string
}

// ParseScope parses the strict scope form: four segments for systemd
// (runtime:domain:action:target) and three for other runtimes
// (runtime:action:target). The looser form that omits the action segment in
// deny-list patterns is handled by the internal pattern parser, not this API.
func ParseScope(s string) (Scope, error) {
	if s == "" {
		return Scope{}, fmt.Errorf("autonomy: 作用域为空")
	}
	parts := strings.Split(s, ":")
	for _, p := range parts {
		if p == "" {
			return Scope{}, fmt.Errorf("autonomy: 作用域 %q 含空段", s)
		}
	}
	rt := parts[0]
	if !contains(runtimeVocabulary, rt) {
		return Scope{}, fmt.Errorf("autonomy: 作用域 %q 的运行时 %q 不在词表内", s, rt)
	}
	if rt == "systemd" {
		if len(parts) != 4 {
			return Scope{}, fmt.Errorf("autonomy: systemd 作用域 %q 必须是四段(runtime:domain:action:target)", s)
		}
		if !contains(domainVocabulary, parts[1]) {
			return Scope{}, fmt.Errorf("autonomy: 作用域 %q 的域 %q 只能是 user 或 system", s, parts[1])
		}
		if !contains(actionVocabulary, parts[2]) {
			return Scope{}, fmt.Errorf("autonomy: 作用域 %q 的动作 %q 不在词表内", s, parts[2])
		}
		return Scope{Runtime: rt, Domain: parts[1], Action: parts[2], Target: parts[3]}, nil
	}
	if len(parts) != 3 {
		return Scope{}, fmt.Errorf("autonomy: %s 作用域 %q 必须是三段(runtime:action:target)", rt, s)
	}
	if !contains(actionVocabulary, parts[1]) {
		return Scope{}, fmt.Errorf("autonomy: 作用域 %q 的动作 %q 不在词表内", s, parts[1])
	}
	return Scope{Runtime: rt, Action: parts[1], Target: parts[2]}, nil
}

// String renders the scope as a string: four segments with a domain, three otherwise.
func (s Scope) String() string {
	if s.Domain != "" {
		return strings.Join([]string{s.Runtime, s.Domain, s.Action, s.Target}, ":")
	}
	return strings.Join([]string{s.Runtime, s.Action, s.Target}, ":")
}

// Matches reports whether this scope (which may contain target wildcards)
// covers another: runtime, domain and action match exactly; only the target
// uses path.Match wildcards (no **).
func (s Scope) Matches(o Scope) bool {
	if s.Runtime != o.Runtime || s.Domain != o.Domain || s.Action != o.Action {
		return false
	}
	ok, err := path.Match(s.Target, o.Target)
	return err == nil && ok
}

// pattern is the looser scope form used by deny lists: only systemd may omit
// the action segment (matching any action); other runtimes must specify
// action:target like ParseScope, so no ad-hoc any-action surface is opened.
type pattern struct {
	runtime string
	domain  string
	action  string
	target  string
}

// parsePattern parses a deny-list scope. systemd:domain[:action]:target;
// other runtimes: runtime:action:target.
func parsePattern(s string) (pattern, error) {
	if s == "" {
		return pattern{}, fmt.Errorf("作用域为空")
	}
	parts := strings.Split(s, ":")
	for _, p := range parts {
		if p == "" {
			return pattern{}, fmt.Errorf("作用域 %q 含空段", s)
		}
	}
	rt := parts[0]
	if !contains(runtimeVocabulary, rt) {
		return pattern{}, fmt.Errorf("作用域 %q 的运行时 %q 不在词表内", s, rt)
	}
	p := pattern{runtime: rt}
	rest := parts[1:]
	if rt == "systemd" {
		switch len(rest) {
		case 2:
			p.domain, p.target = rest[0], rest[1]
			if !contains(domainVocabulary, p.domain) {
				return pattern{}, fmt.Errorf("作用域 %q 的域 %q 只能是 user 或 system", s, p.domain)
			}
		case 3:
			p.domain, p.action, p.target = rest[0], rest[1], rest[2]
			if !contains(domainVocabulary, p.domain) {
				return pattern{}, fmt.Errorf("作用域 %q 的域 %q 只能是 user 或 system", s, p.domain)
			}
			if !contains(actionVocabulary, p.action) {
				return pattern{}, fmt.Errorf("作用域 %q 的动作 %q 不在词表内", s, p.action)
			}
		default:
			return pattern{}, fmt.Errorf("systemd 作用域 %q 必须是三段或四段", s)
		}
		return p, nil
	}
	switch len(rest) {
	case 2:
		p.action, p.target = rest[0], rest[1]
		if !contains(actionVocabulary, p.action) {
			return pattern{}, fmt.Errorf("作用域 %q 的动作 %q 不在词表内", s, p.action)
		}
	default:
		return pattern{}, fmt.Errorf("%s 作用域 %q 必须是三段(runtime:action:target)", rt, s)
	}
	return p, nil
}

// matches reports whether the pattern covers the target scope: an omitted action segment matches any action.
func (p pattern) matches(t Scope) bool {
	if p.runtime != t.Runtime || p.domain != t.Domain {
		return false
	}
	if p.action != "" && p.action != t.Action {
		return false
	}
	ok, err := path.Match(p.target, t.Target)
	return err == nil && ok
}

// validPattern verifies the target wildcard parses with path.Match, so a bad pattern cannot silently fail to match at runtime.
func validPattern(target string) error {
	if _, err := path.Match(target, ""); err != nil {
		return fmt.Errorf("目标通配 %q 非法: %w", target, err)
	}
	return nil
}

func contains(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}
