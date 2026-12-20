// The three tiers and classification results: tier semantics and an attribute model that may tighten at any time.
package autonomy

// Tier is the autonomy tier: auto executes directly, confirm requires a valid
// grant, and human only produces a proposal.
type Tier string

const (
	// TierAuto lets the AI apply directly, still subject to the downgrade condition.
	TierAuto Tier = "auto"
	// TierConfirm requires a valid grant matching the scope before apply.
	TierConfirm Tier = "confirm"
	// TierHuman never applies (even with a grant) and only returns a proposal.
	TierHuman Tier = "human"
)

// Decision reasons: the matched rule source determines the tier, so audits can trace it back.
const (
	ReasonDeny     = "deny"
	ReasonDomain   = "domain"
	ReasonUserRule = "user-rule"
	ReasonPreset   = "preset"
	// ReasonFallback is the fail-closed fallback: no match, unknown attributes or malformed rules all land here.
	ReasonFallback = "fallback"
)

// Attributes are object properties probed by the caller and passed in.
// Attribute authority is one-way: it may always tighten, and only one
// combination permits relaxing.
type Attributes struct {
	// Kind identifies the resource kind of the target (service / task /
	// container / ...; the vocabulary belongs to the consumer). It only selects
	// the kind-scoped high-risk list: an empty Kind applies no kind-scoped list
	// at all.
	Kind string
	// Domain counts as the user domain only for the literal "user"; all other values (including empty) are treated as strictest.
	Domain   string
	HighRisk bool
	Enabled  bool
	Running  bool
	// When Known is false the result is always the third tier, user rules included.
	Known bool
}

// Decision is the result of one classification.
type Decision struct {
	Tier Tier
	// Reason is the matched rule source (see the Reason constants).
	Reason string
	// RequiredScope gives the required scope string when Tier==confirm, for error messages and grant issuance.
	RequiredScope []string
}
