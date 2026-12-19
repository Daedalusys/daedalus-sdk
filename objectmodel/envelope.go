// Envelope layer of package objectmodel: Object is the unified container for
// desired state (spec) and observed state (status); both Resource declarations
// and ServiceState observations project into it.
//
// This file is the single source of truth for envelope shape; the controller
// contract types in daedalus-core alias this package and must not define a
// second copy. The wire contract is pinned byte-for-byte by golden round trips
// in envelope_test.go (key order = field declaration order).
package objectmodel

import (
	"encoding/json"
	"maps"
	"slices"
	"time"
)

// Object is the top-level contract object: kind + metadata identify the
// resource, spec carries desired state, and status carries observations. Spec
// is provider-domain raw JSON; this package neither understands nor validates
// its internal shape.
type Object struct {
	APIVersion string          `json:"api_version"`
	Kind       Kind            `json:"kind"`
	Metadata   Metadata        `json:"metadata"`
	Spec       json.RawMessage `json:"spec"`
	Status     Status          `json:"status"`
}

// Metadata holds the object's name and label dimensions. Generation counts
// desired-state versions: the spec writer increments it and the observer writes
// back Status.ObservedGeneration for comparison. UID and ResourceVersion are
// optional fields the controller reconcile loop can read and write; this layer
// only defines and validates them, while providers populate them after
// set/apply. BumpGeneration increments only Generation and never
// ResourceVersion (the latter is managed by the version reconciler).
type Metadata struct {
	Name            string            `json:"name"`
	Labels          map[string]string `json:"labels,omitempty"`
	Annotations     map[string]string `json:"annotations,omitempty"`
	Generation      int64             `json:"generation"`
	UID             string            `json:"uid,omitempty"`
	ResourceVersion string            `json:"resource_version,omitempty"`
	OwnerReferences []OwnerReference  `json:"owner_references,omitempty"`
	Finalizers      []Finalizer       `json:"finalizers,omitempty"`
}

// OwnerReference points to a parent object, used by ownerRef chains to build
// parent-child relationships and GC topology. Kind must be one of the closed
// enum values (validation is centralized in Validate); a non-empty UID follows
// the same rules as Metadata.UID; APIVersion / Controller / BlockOwnerDeletion
// reuse k8s OwnerReference field names but align semantics with Daedalus:
// GC logic is out of scope for this layer, so the fields only exist and validate.
type OwnerReference struct {
	APIVersion         string `json:"api_version,omitempty"`
	Kind               Kind   `json:"kind"`
	Name               string `json:"name"`
	UID                string `json:"uid,omitempty"`
	Controller         bool   `json:"controller,omitempty"`
	BlockOwnerDeletion bool   `json:"block_owner_deletion,omitempty"`
}

// Finalizer is a delayed-deletion hook name (convention: reverse DNS + short
// action word, e.g. "daedalus.core/protect"). This layer only defines the type
// and add/remove/contains helpers; the controller logic that triggers GC from
// finalizers lives elsewhere.
type Finalizer string

// Status is the observation payload: version comparison, condition list and
// provider raw properties (e.g. verbatim systemctl key-value pairs).
type Status struct {
	ObservedGeneration int64             `json:"observed_generation"`
	Conditions         []Condition       `json:"conditions,omitempty"`
	Properties         map[string]string `json:"properties,omitempty"`
}

// Condition is a three-state condition entry; Status takes
// ConditionTrue/False/Unknown. This layer pins shape only and leaves value
// validation to consumers.
type Condition struct {
	Type               string    `json:"type"`
	Status             string    `json:"status"`
	Reason             string    `json:"reason,omitempty"`
	Message            string    `json:"message,omitempty"`
	LastTransitionTime time.Time `json:"last_transition_time"`
}

// Three-state condition tokens (wire values, capitalized to distinguish from boolean semantics).
const (
	ConditionTrue    = "True"
	ConditionFalse   = "False"
	ConditionUnknown = "Unknown"
)

// ResourceSpec is the shape declaration projected into Object.Spec.
// DesiredState vocabulary belongs to each provider; this package does not
// enumerate it.
type ResourceSpec struct {
	DesiredState string `json:"desired_state,omitempty"`
}

// Object projects a manifest declaration into the envelope.
// Labels/Annotations/Generation are left empty: the spec writer fills them, and
// pre-populating them on the declaration side only yields unmaintained blanks.
func (r Resource) Object() Object {
	spec, _ := json.Marshal(ResourceSpec{DesiredState: r.DesiredState})
	return Object{
		Kind:     r.Kind,
		Metadata: Metadata{Name: r.Name},
		Spec:     spec,
	}
}

// Object projects a query/status payload into the envelope: desired state goes
// into spec, raw properties and conditions into status. An observation has no
// version source, so ObservedGeneration stays zero for the reconciler to fill.
// Both conditions and properties are copied: consumers writing back to the
// envelope must not mutate the observation payload itself.
func (s ServiceState) Object() Object {
	spec, _ := json.Marshal(ResourceSpec{DesiredState: s.DesiredState})
	return Object{
		Kind:     Kind(s.Kind),
		Metadata: Metadata{Name: s.Name},
		Spec:     spec,
		Status: Status{
			Conditions: slices.Clone(s.Conditions),
			Properties: maps.Clone(s.Properties),
		},
	}
}

// GetCondition looks up a condition entry by Type.
func (s Status) GetCondition(condType string) (Condition, bool) {
	for _, c := range s.Conditions {
		if c.Type == condType {
			return c, true
		}
	}
	return Condition{}, false
}

// UpsertCondition overwrites the condition by Type, appending when absent. The
// return value reports whether a state transition occurred: repeated writes of
// the same Status update only reason/message and keep the original
// LastTransitionTime — unchanged polling must not forge a transition time.
func (s *Status) UpsertCondition(c Condition) bool {
	for i := range s.Conditions {
		if s.Conditions[i].Type != c.Type {
			continue
		}
		if s.Conditions[i].Status == c.Status {
			c.LastTransitionTime = s.Conditions[i].LastTransitionTime
			s.Conditions[i] = c
			return false
		}
		s.Conditions[i] = c
		return true
	}
	s.Conditions = append(s.Conditions, c)
	return true
}

// Label reads a single label value.
func (m Metadata) Label(key string) (string, bool) {
	v, ok := m.Labels[key]
	return v, ok
}

// MatchLabels reports whether the labels cover every key-value pair in sel;
// an empty sel is always true. This is the read-side entry for the reconcile
// loop to filter resources by label.
func (m Metadata) MatchLabels(sel map[string]string) bool {
	for k, v := range sel {
		if got, ok := m.Labels[k]; !ok || got != v {
			return false
		}
	}
	return true
}

// BumpGeneration increments the desired version and returns the new value.
// ResourceVersion is owned by the version reconciler and untouched here — the
// desired side writes Generation and the observed side writes
// Status.ObservedGeneration for comparison; ResourceVersion is the apiserver's
// internal monotonic number, filled by the provider when writing spec. The
// responsibilities are split, so BumpGeneration must not cross that line.
func (m *Metadata) BumpGeneration() int64 {
	m.Generation++
	return m.Generation
}

// SetLabel writes a label (key must be non-empty; nil map is lazily
// initialized). An empty key is a semantic error and panics — labels feed label
// selectors, and an empty key makes MatchLabels always match, violating the
// filter-by-label contract and intolerable at runtime.
func (m *Metadata) SetLabel(key, value string) {
	if key == "" {
		panic("objectmodel: SetLabel key 不得为空")
	}
	if m.Labels == nil {
		m.Labels = make(map[string]string)
	}
	m.Labels[key] = value
}

// SetAnnotation writes an annotation (nil map is lazily initialized).
// Annotations do not feed label selectors and are decoupled from labels; an
// empty key does not panic but is not written either — intentionally different
// from SetLabel to keep the two semantics distinct.
func (m *Metadata) SetAnnotation(key, value string) {
	if key == "" {
		return
	}
	if m.Annotations == nil {
		m.Annotations = make(map[string]string)
	}
	m.Annotations[key] = value
}

// HasLabel reports whether key exists (nil Labels means no match, safely). It
// uses a value receiver to match Label / MatchLabels (read side needs no pointer).
func (m Metadata) HasLabel(key string) bool {
	_, ok := m.Labels[key]
	return ok
}

// AddFinalizer appends a finalizer (returns false if present, true if added).
// An empty string is a semantic error and rejected — finalizers are a controller
// hook contract, and an empty string would make GC always hit the "unprotected"
// branch, intolerable at runtime.
func (m *Metadata) AddFinalizer(f Finalizer) bool {
	if f == "" {
		return false
	}
	for _, existing := range m.Finalizers {
		if existing == f {
			return false
		}
	}
	m.Finalizers = append(m.Finalizers, f)
	return true
}

// RemoveFinalizer removes a finalizer (returns true if present, false if absent).
func (m *Metadata) RemoveFinalizer(f Finalizer) bool {
	for i, existing := range m.Finalizers {
		if existing != f {
			continue
		}
		m.Finalizers = append(m.Finalizers[:i], m.Finalizers[i+1:]...)
		return true
	}
	return false
}

// HasFinalizer reports whether the finalizer is present.
func (m *Metadata) HasFinalizer(f Finalizer) bool {
	for _, existing := range m.Finalizers {
		if existing == f {
			return true
		}
	}
	return false
}

// FilterByLabels returns objects whose metadata matches every key-value pair in
// sel (preserving input order). Empty/nil sel returns all, matching MatchLabels
// ("empty selector is always true"). The returned slice is always a copy of the
// input (the empty-selector path explicitly uses slices.Clone), so consumer
// sorting or re-filtering cannot mutate the original slice.
func FilterByLabels(objs []Object, sel map[string]string) []Object {
	if len(objs) == 0 {
		return []Object{}
	}
	if len(sel) == 0 {
		return slices.Clone(objs)
	}
	out := make([]Object, 0, len(objs))
	for _, o := range objs {
		if o.Metadata.MatchLabels(sel) {
			out = append(out, o)
		}
	}
	return out
}
