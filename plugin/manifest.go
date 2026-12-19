// Package plugin defines the daedalus-plugin format: manifest schema, zip
// packager and verifier.
//
// It implements the plugin container format (analogous to VSIX's
// extension.vsixmanifest) in three files: manifest (schema and per-field
// validation), pack (directory -> zip with per-entry sha256 injection), and
// verify (zip-slip-safe extraction + manifest/checksum/executable-bit checks).
//
// Design boundaries:
//   - permissions is a declarative capability request; the verifier checks only
//     its JSON shape and does not compare against policy.toml enforcement values;
//   - the single source of truth for resources (Object Model resource
//     declarations) is the objectmodel package; this package delegates
//     per-entry validation instead of duplicating shape rules;
//   - integrity is sha256 only, no signatures; no runtime network install.
package plugin

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/Daedalusys/daedalus-sdk/objectmodel"
)

// ManifestFileName is the fixed plugin manifest file name at the package root.
const ManifestFileName = "daedalus.plugin.json"

const (
	TypeCopilot    = "copilot"
	TypeCapability = "capability"
	TypeController = "controller" // declarative reservation: validation is the whole semantics, no runtime branch (host is type-agnostic)
)

// Runtime enum values: declared as Runtime values so host switch can compare directly with m.Runtime.
var (
	RuntimeNative     = Runtime{Name: "native"}     // Go static binary, exec directly
	RuntimeDeno       = Runtime{Name: "deno"}       // Deno script; entrypoint gives deno run arguments
	RuntimeController = Runtime{Name: "controller"} // pairs with TypeController
)

// idPattern is the plugin id grammar: lowercase alphanumeric segments separated by single '.'.
var idPattern = regexp.MustCompile(`^[a-z0-9]+(\.[a-z0-9]+)*$`)

// ValidID reports whether s is a valid plugin id (same grammar as
// Manifest.Validate's id rule, avoiding drift between two copies); hosts use it
// to reject path injection such as '../'.
func ValidID(s string) bool { return idPattern.MatchString(s) }

// semverPattern is the full SemVer 2.0.0 grammar (major.minor.patch[-prerelease][+build]).
var semverPattern = regexp.MustCompile(
	`^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)` +
		`(-((0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)` +
		`(\.(0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?` +
		`(\+([0-9a-zA-Z-]+(\.[0-9a-zA-Z-]+)*))?$`)

// apiVersionPattern is a loose semantic-version check for api_version
// (major.minor.patch prefix with optional v prefix; no third-party semver lib).
var apiVersionPattern = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+`)

// spdxPattern is a loose SPDX identifier check (alphanumerics plus . and -).
var spdxPattern = regexp.MustCompile(`^[A-Za-z0-9.\-]+$`)

// emailPattern is a loose maintainer email format check (contains @ and .).
var emailPattern = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`)

// Permissions is a declarative permission request (read/write/run paths and an
// executable allowlist). Non-enforcing: the host derives systemd sandbox/Deno
// permission flags from it, and this package only validates its shape.
type Permissions struct {
	Read  []string `json:"read"`
	Write []string `json:"write"`
	Run   []string `json:"run"`
}

// Runtime declares the plugin runtime: Name is one of {deno, native,
// controller}; Version is optional (runtime version, e.g. Deno 2.1.4).
type Runtime struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

// String returns a readable form: Name alone, or "Name Version" when Version is non-empty.
func (r Runtime) String() string {
	if r.Version == "" {
		return r.Name
	}
	return r.Name + " " + r.Version
}

// Manifest is the complete daedalus.plugin.json schema.
// Checksums is injected by the packager (entry path -> "sha256:<hex>") and may
// be omitted from hand-written manifests.
type Manifest struct {
	ID          string                  `json:"id"`
	Name        string                  `json:"name"`
	Version     string                  `json:"version"`
	Type        string                  `json:"type"`
	Runtime     Runtime                 `json:"runtime"`
	Executable  string                  `json:"executable"`
	Entrypoint  []string                `json:"entrypoint,omitempty"`
	Permissions *Permissions            `json:"permissions,omitempty"`
	Tools       []string                `json:"tools,omitempty"`
	Resources   []*objectmodel.Resource `json:"resources,omitempty"` // entry schema source of truth is the objectmodel package
	I18N        []string                `json:"i18n,omitempty"`
	Checksums   map[string]string       `json:"checksums,omitempty"`
	APIVersion  string                  `json:"api_version"` // plugin format schema version (semver, required)
	License     string                  `json:"license"`     // SPDX identifier (required)
	Maintainer  string                  `json:"maintainer"`  // maintainer email (required)
}

// UnmarshalJSON accepts two forms of the runtime field: string "deno" ->
// Runtime{Name}, or object {"name","version"} -> full Runtime. Other fields
// keep ParseManifest's DisallowUnknownFields semantics: once json.Unmarshaler
// is implemented the outer Decoder no longer matches fields, so this method
// must reject unknown keys itself.
func (m *Manifest) UnmarshalJSON(data []byte) error {
	type manifestAlias struct {
		ID          string                  `json:"id"`
		Name        string                  `json:"name"`
		Version     string                  `json:"version"`
		Type        string                  `json:"type"`
		Runtime     json.RawMessage         `json:"runtime"`
		Executable  string                  `json:"executable"`
		Entrypoint  []string                `json:"entrypoint,omitempty"`
		Permissions *Permissions            `json:"permissions,omitempty"`
		Tools       []string                `json:"tools,omitempty"`
		Resources   []*objectmodel.Resource `json:"resources,omitempty"`
		I18N        []string                `json:"i18n,omitempty"`
		Checksums   map[string]string       `json:"checksums,omitempty"`
		APIVersion  string                  `json:"api_version"`
		License     string                  `json:"license"`
		Maintainer  string                  `json:"maintainer"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var a manifestAlias
	if err := dec.Decode(&a); err != nil {
		return err
	}
	*m = Manifest{
		ID: a.ID, Name: a.Name, Version: a.Version, Type: a.Type,
		Executable: a.Executable, Entrypoint: a.Entrypoint, Permissions: a.Permissions,
		Tools: a.Tools, Resources: a.Resources, I18N: a.I18N, Checksums: a.Checksums,
		APIVersion: a.APIVersion, License: a.License, Maintainer: a.Maintainer,
	}
	if len(a.Runtime) == 0 {
		return nil
	}
	if a.Runtime[0] == '"' {
		var name string
		if err := json.Unmarshal(a.Runtime, &name); err != nil {
			return err
		}
		m.Runtime = Runtime{Name: name}
		return nil
	}
	var rt Runtime
	if err := json.Unmarshal(a.Runtime, &rt); err != nil {
		return err
	}
	m.Runtime = rt
	return nil
}

// ParseManifest parses a manifest from JSON bytes: rejects unknown fields
// (mistyped keys must error rather than be silently dropped) and trailing JSON
// garbage, and requires a top-level object.
func ParseManifest(data []byte) (*Manifest, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var m Manifest
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("manifest 解析失败: %w", err)
	}
	if err := dec.Decode(new(json.RawMessage)); err != io.EOF {
		return nil, fmt.Errorf("manifest 解析失败: JSON 文档后存在尾随内容")
	}
	return &m, nil
}

// LoadManifestFile reads and parses a manifest file on disk (packager entry).
func LoadManifestFile(path string) (*Manifest, error) {
	data, err := readFileLimited(path, MaxManifestSize)
	if err != nil {
		return nil, err
	}
	m, err := ParseManifest(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ManifestFileName, err)
	}
	return m, nil
}

// Validate applies validation rules one by one and rejects on any failure
// (fail-closed); every error names the field and reason. Covers required-field
// formats, relative-path constraints for executable/checksums keys, non-empty
// entrypoint/tools elements, per-entry resources delegated to
// objectmodel.ValidateResource, and checksum values of "sha256:<64hex>".
func (m *Manifest) Validate() error {
	if m.ID == "" {
		return fmt.Errorf("字段 id 缺失:必填,如 \"daedalus.copilot\"")
	}
	if !idPattern.MatchString(m.ID) {
		return fmt.Errorf("字段 id 非法:%q 不匹配 ^[a-z0-9]+(\\.[a-z0-9]+)*$(仅允许小写字母数字段以点分层)", m.ID)
	}
	if m.Name == "" {
		return fmt.Errorf("字段 name 缺失:必填,插件显示名")
	}
	if m.Version == "" {
		return fmt.Errorf("字段 version 缺失:必填,语义化版本 x.y.z")
	}
	if !semverPattern.MatchString(m.Version) {
		return fmt.Errorf("字段 version 非法:%q 不是合法语义化版本(要求 major.minor.patch)", m.Version)
	}
	if m.Type != TypeCopilot && m.Type != TypeCapability && m.Type != TypeController {
		return fmt.Errorf("字段 type 非法:%q 不在枚举 {%s, %s, %s} 内", m.Type, TypeCopilot, TypeCapability, TypeController)
	}
	if m.Runtime.Name != RuntimeNative.Name && m.Runtime.Name != RuntimeDeno.Name && m.Runtime.Name != RuntimeController.Name {
		return fmt.Errorf("字段 runtime 非法:%q 不在枚举 {%s, %s, %s} 内", m.Runtime.Name, RuntimeNative.Name, RuntimeDeno.Name, RuntimeController.Name)
	}
	if m.APIVersion == "" {
		return fmt.Errorf("字段 api_version 缺失:必填,语义化版本 x.y.z")
	}
	if !apiVersionPattern.MatchString(m.APIVersion) {
		return fmt.Errorf("字段 api_version 非法:%q 不是合法语义化版本(要求 major.minor.patch)", m.APIVersion)
	}
	if m.License == "" {
		return fmt.Errorf("字段 license 缺失:必填,SPDX 标识")
	}
	if !spdxPattern.MatchString(m.License) {
		return fmt.Errorf("字段 license 非法:%q 不是合法 SPDX 标识", m.License)
	}
	if m.Maintainer == "" {
		return fmt.Errorf("字段 maintainer 缺失:必填,维护者邮箱")
	}
	if !emailPattern.MatchString(m.Maintainer) {
		return fmt.Errorf("字段 maintainer 非法:%q 不是合法邮箱格式", m.Maintainer)
	}
	if err := ValidateRelativePath("executable", m.Executable); err != nil {
		return err
	}
	for i, arg := range m.Entrypoint {
		if arg == "" {
			return fmt.Errorf("字段 entrypoint[%d] 非法:元素不得为空字符串", i)
		}
		if strings.IndexByte(arg, 0) >= 0 {
			return fmt.Errorf("字段 entrypoint[%d] 非法:不得包含空字节(\\0)", i)
		}
	}
	for i, tool := range m.Tools {
		if tool == "" {
			return fmt.Errorf("字段 tools[%d] 非法:工具名必须是非空字符串", i)
		}
	}
	// Shape rules live in the objectmodel package (single source of truth);
	// errors carry the resources[i] field path. Absent or empty arrays iterate
	// zero times, leaving legacy manifests unchanged.
	for i, res := range m.Resources {
		if err := objectmodel.ValidateResource(res); err != nil {
			return fmt.Errorf("字段 resources[%d] 非法:%w", i, err)
		}
	}
	if err := validatePermList("permissions.read", m.permissionsRead()); err != nil {
		return err
	}
	if err := validatePermList("permissions.write", m.permissionsWrite()); err != nil {
		return err
	}
	if err := validatePermList("permissions.run", m.permissionsRun()); err != nil {
		return err
	}
	for entry, sum := range m.Checksums {
		if err := ValidateRelativePath("checksums 键", entry); err != nil {
			return err
		}
		if !validChecksum(sum) {
			return fmt.Errorf("字段 checksums[%q] 非法:%q 不是 \"sha256:<64位十六进制>\" 格式", entry, sum)
		}
	}
	return nil
}

func (m *Manifest) permissionsRead() []string {
	if m.Permissions == nil {
		return nil
	}
	return m.Permissions.Read
}

func (m *Manifest) permissionsWrite() []string {
	if m.Permissions == nil {
		return nil
	}
	return m.Permissions.Write
}

func (m *Manifest) permissionsRun() []string {
	if m.Permissions == nil {
		return nil
	}
	return m.Permissions.Run
}

// validatePermList validates permission array elements: non-empty and NUL-free (declarative field, shape check only).
func validatePermList(field string, list []string) error {
	for i, p := range list {
		if p == "" {
			return fmt.Errorf("字段 %s[%d] 非法:权限路径不得为空字符串", field, i)
		}
		if strings.IndexByte(p, 0) >= 0 {
			return fmt.Errorf("字段 %s[%d] 非法:权限路径不得包含空字节(\\0)", field, i)
		}
	}
	return nil
}

// ValidateRelativePath validates an in-package relative path: required, and
// free of NUL bytes, '..' segments and absolute paths. Shared by executable,
// checksums keys and zip entry names; each error names the field.
func ValidateRelativePath(field, path string) error {
	if path == "" {
		return fmt.Errorf("字段 %s 缺失:必填相对路径", field)
	}
	if strings.IndexByte(path, 0) >= 0 {
		return fmt.Errorf("字段 %s 非法:%q 包含空字节(\\0)", field, path)
	}
	if strings.HasPrefix(path, "/") {
		return fmt.Errorf("字段 %s 非法:%q 是绝对路径,必须以包根为基准的相对路径", field, path)
	}
	if strings.Contains(path, `\`) {
		return fmt.Errorf("字段 %s 非法:%q 包含反斜杠,包内路径仅允许 POSIX '/' 分隔", field, path)
	}
	for _, seg := range strings.Split(path, "/") {
		if seg == ".." {
			return fmt.Errorf("字段 %s 非法:%q 包含 '..' 路径穿越段", field, path)
		}
	}
	if strings.HasSuffix(path, "/") {
		return fmt.Errorf("字段 %s 非法:%q 以 '/' 结尾,必须是文件路径", field, path)
	}
	return nil
}
