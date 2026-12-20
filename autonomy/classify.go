// Tier classification: pure function; evaluation order is rule priority (first match wins).
package autonomy

import "strings"

// Classify decides the autonomy tier for the target scope. Order is fixed:
// deny list (including kind-scoped names and machine high-risk attributes) ->
// domain gate -> unknown-attributes gate -> user rules -> factory presets ->
// third-tier fallback; no configuration can relax any earlier layer. auto holds
// only for start + enabled + !running with known attributes, otherwise it
// downgrades to confirm; factory presets and user rules are treated identically.
func (c *Config) Classify(target Scope, attrs Attributes) Decision {
	if c == nil {
		return Decision{Tier: TierHuman, Reason: ReasonFallback}
	}
	if c.hitDeny(target, attrs) || attrs.HighRisk {
		return Decision{Tier: TierHuman, Reason: ReasonDeny}
	}
	// Objects outside the user domain cannot be relaxed: the runtime system
	// domain is blocked first, and the attribute domain is strict unless it is
	// the literal "user" (empty string, case variants and any other value).
	if target.Runtime == "systemd" && target.Domain == "system" {
		return Decision{Tier: TierHuman, Reason: ReasonDomain}
	}
	if attrs.Domain != "user" {
		return Decision{Tier: TierHuman, Reason: ReasonDomain}
	}
	// Unknown attributes always fall to the third tier: the only unconditional fail-closed boundary in the spec, user rules included.
	if !attrs.Known {
		return Decision{Tier: TierHuman, Reason: ReasonFallback}
	}
	if d, ok := c.matchRules(c.Rules, target, attrs, ReasonUserRule); ok {
		return d
	}
	if d, ok := c.matchRules(c.Presets, target, attrs, ReasonPreset); ok {
		return d
	}
	return Decision{Tier: TierHuman, Reason: ReasonFallback}
}

// hitDeny reports whether the target matches the deny list: scope patterns match
// segment by segment, and bare-name prefixes match by prefix (same semantics as
// fleet high_risk_services). Malformed entries count as hits: the safety list
// prefers over-blocking over silently failing open.
//
// The kind-scoped list is additive. The flat Deny/DenyNames above still apply
// to every kind; a name from DenyNamesByKind[attrs.Kind] only adds hits for
// that kind, and an empty Kind or an unconfigured kind adds none.
func (c *Config) hitDeny(target Scope, attrs Attributes) bool {
	for _, raw := range c.Deny {
		p, err := parsePattern(raw)
		if err != nil {
			return true
		}
		if p.matches(target) {
			return true
		}
	}
	for _, name := range c.DenyNames {
		if strings.HasPrefix(target.Target, name) {
			return true
		}
	}
	for _, name := range c.DenyNamesByKind[attrs.Kind] {
		if strings.HasPrefix(target.Target, name) {
			return true
		}
	}
	return false
}

// matchRules evaluates rules in order and returns on the first match; an auto
// tier must also pass the downgrade condition. Malformed rules (scope parse
// failure or tier outside the three values) fail closed to the third tier, the
// same direction as hitDeny on malformed entries: silently skipping relaxes.
func (c *Config) matchRules(rules []Rule, target Scope, attrs Attributes, reason string) (Decision, bool) {
	for _, rule := range rules {
		pattern, err := ParseScope(rule.Scope)
		if err != nil {
			return Decision{Tier: TierHuman, Reason: ReasonFallback}, true
		}
		switch rule.Tier {
		case TierAuto, TierConfirm, TierHuman:
		default:
			return Decision{Tier: TierHuman, Reason: ReasonFallback}, true
		}
		if !pattern.Matches(target) {
			continue
		}
		tier := rule.Tier
		if tier == TierAuto && !canDowngrade(target, attrs) {
			tier = TierConfirm
		}
		d := Decision{Tier: tier, Reason: reason}
		if tier == TierConfirm {
			d.RequiredScope = []string{target.String()}
		}
		return d, true
	}
	return Decision{}, false
}

// canDowngrade is the sole downgrade condition: start + enabled + !running + known attributes.
func canDowngrade(target Scope, attrs Attributes) bool {
	return target.Action == "start" && attrs.Enabled && !attrs.Running && attrs.Known
}
