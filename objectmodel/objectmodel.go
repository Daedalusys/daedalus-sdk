// Package objectmodel defines the typed resource schema of the AIOS object model.
//
// Every agent change to the OS acts on a "resource" (Resource) described by the
// tuple kind + name + desired_state, rather than ad-hoc bare commands.
// Resources are declared in the daedalus.plugin.json `resources` array and
// routed by kind to the corresponding capability server; whether each kind is
// allowed is enforced by the policy.toml `[objectmodel].enabled_kinds` gate.
// This package owns the declaration type Resource (manifest declaration) and
// ServiceState (shared query result for service.query / service.list / status
// payloads), plus the spec/status envelope Object in envelope.go — both kinds
// of payload project into the same envelope, the single shape source for the
// object model.
//
// Validation follows the same style as internal/policy: Validate aggregates all
// defects and reports them at once (fail-closed; config accidents must not
// silently relax). This package does only shape validation and is unaware of
// the enabled_kinds gate — accepting reserved kinds in the validator while the
// policy layer rejects disabled kinds is a deliberate two-layer design,
// consistent with shellpolicy/policy fail-closed layering.
package objectmodel

import (
	"fmt"
	"slices"
	"strings"
)

// Kind is the closed resource-category enum (lowercase wire tokens matching
// manifest JSON and policy.toml enabled_kinds verbatim).
type Kind string

// Eight resource constants. Only KindService has a provider; the rest are
// reserved enum slots. Validator acceptance only opens the type layer; actual
// allowance is decided fail-closed by the enabled_kinds policy gate.
const (
	KindService     Kind = "service" // systemd unit (the only category with a provider here: daedalus.service / daedalus-tx)
	KindPackage     Kind = "package"
	KindContainer   Kind = "container"
	KindCapability  Kind = "capability"
	KindTask        Kind = "task"
	KindTransaction Kind = "transaction"
	KindPolicy      Kind = "policy"
	// KindFile is the modified file itself, paired with the agent's per-file
	// snapshot; unlike package/service, its rollback point is a file-level copy,
	// not host state.
	KindFile Kind = "file"
)

// kindRegistry is the single registry of Kind constants (shared by AllKinds
// and validation; a new constant must be registered here or the cross-package
// drift test fails).
var kindRegistry = []Kind{
	KindService, KindPackage, KindContainer, KindCapability,
	KindTask, KindTransaction, KindPolicy, KindFile,
}

// AllKinds returns a copy of all defined Kind constants (stable order; mutating the result does not affect the internal registry).
func AllKinds() []Kind {
	return slices.Clone(kindRegistry)
}

// validKind reports whether k is in the registry. Linear scan over 8 entries:
// the constant set is tiny, not worth a map's initialization and shared state.
func validKind(k Kind) bool {
	for _, v := range kindRegistry {
		if k == v {
			return true
		}
	}
	return false
}

// HasRollbackPoint reports whether the kind has a host-independent built-in
// rollback point. Only file has one: the agent restores from a single-file copy
// snapshot, which works on any ext4/xfs host. package / service change host
// state and have no built-in restore; their rollback point depends on the
// node's snapshot mechanism, a node-level concern this table does not answer.
func HasRollbackPoint(k Kind) bool {
	return k == KindFile
}

// HasRollbackHandle reports whether a change of this kind can produce a
// rollback handle (transaction handle) after apply. package / service restore
// through host-owned ledgers (dnf history undo / apt before-state / systemd
// unit snapshots), not filesystem snapshots.
//
// Kept separate from HasRollbackPoint because their timing differs: a built-in
// rollback point holds before apply, while a handle is only known after apply
// (if not captured, the executor reclassifies the outcome as refused). Merging
// them into one table would bias the semantics of one side by the other.
func HasRollbackHandle(k Kind) bool {
	return k == KindPackage || k == KindService
}

// AdmitsHighRisk reports whether a high-risk change on this kind has a
// promisable restore mechanism: a built-in rollback point or a rollback handle
// the executor can produce.
//
// This is the single decision shared by control-plane admission (scheduler
// decides whether to send an RPC) and agent admission (apply_intent decides
// whether to accept). Duplicating it on both sides caused real acceptance
// drift: the control plane checked only kind == file and blocked all
// package / service high-risk changes while the agent would have accepted them
// — two readings of one contract.
func AdmitsHighRisk(k Kind) bool {
	return HasRollbackPoint(k) || HasRollbackHandle(k)
}

// Resource is the entry type of the manifest `resources` array: a plugin
// declares which instances of which resource category it manages and what
// desired state they should have. DesiredState vocabulary is defined by each
// provider (e.g. active/inactive for service); this layer does not enumerate it.
type Resource struct {
	Kind         Kind   `json:"kind"`          // resource category (must be one of the defined constants)
	Name         string `json:"name"`          // resource name (single segment, no path semantics; "*" is a whole-category wildcard)
	DesiredState string `json:"desired_state"` // desired state (provider vocabulary, may be empty)
}

// ServiceState is the query/status payload type for service resources (shared
// by service.query, service.list and state.jsonl). Properties keys are verbatim
// systemctl property names; Kind is a bare string rather than typed Kind so
// deserialization needs no conversion. Conditions is a derived semantic layer on
// top of Properties (generated by the provider after observation), not a
// replacement for Properties.
type ServiceState struct {
	Kind         string            `json:"kind"`                 // always "service" (same vocabulary as serialized Resource.Kind)
	Name         string            `json:"name"`                 // unit name (e.g. "sshd.service")
	DesiredState string            `json:"desired_state"`        // desired state; query results may be empty (observed state has no desired state)
	Properties   map[string]string `json:"properties"`           // verbatim systemctl property key-value pairs
	Conditions   []Condition       `json:"conditions,omitempty"` // derived semantics over Properties, generated by the provider after observation
}

// Validate checks resource declarations field by field and reports all defects
// at once (fail-closed): Kind is required and must be in the closed registry;
// Name is required and free of NUL bytes, '/' and ".." (a resource name is a
// single-segment identifier, blocking traversal when consumers splice Name into
// paths or unit names). DesiredState has no enum validation: its vocabulary
// belongs to each provider, and this layer pins only shape (empty allowed).
func (r *Resource) Validate() error {
	if r == nil {
		return fmt.Errorf("objectmodel: resource 条目缺失:数组元素不得为 null")
	}
	var problems []string
	if r.Kind == "" {
		problems = append(problems, `字段 "kind" 缺失:必填,取值为已定义资源类别`)
	} else if !validKind(r.Kind) {
		problems = append(problems, fmt.Sprintf(`字段 "kind" 非法:%q 不在资源类别枚举内`, r.Kind))
	}
	switch {
	case r.Name == "":
		problems = append(problems, `字段 "name" 缺失:必填,资源名或 "*" 通配`)
	default:
		if strings.IndexByte(r.Name, 0) >= 0 {
			problems = append(problems, `字段 "name" 非法:不得包含空字节(\0)`)
		}
		if strings.ContainsRune(r.Name, '/') {
			problems = append(problems, `字段 "name" 非法:不得包含路径分隔符 '/'`)
		}
		if strings.Contains(r.Name, "..") {
			problems = append(problems, `字段 "name" 非法:不得包含路径回溯段 ".."`)
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("objectmodel: Resource 校验失败: %s", strings.Join(problems, "; "))
	}
	return nil
}

// ValidateResource is the package-level form of (*Resource).Validate for
// manifest validation to call per entry of `resources`; nil entries are rejected too.
func ValidateResource(r *Resource) error {
	return r.Validate()
}
