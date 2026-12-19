// Package blueprint holds the base type layer for the daedalus.blueprint
// capability plugin.
//
// It carries shared type definitions and blueprint validation itself; the
// registry, secret reference resolution, confirm_token contract and MCP server
// live in separate files in this directory.
package blueprint

import (
	"errors"
	"strings"
)

// Blueprint describes one blueprint at runtime: a reusable, parameterized
// configuration generation script (render template + validate + reload), built
// and validated from manifest.json via New.
type Blueprint struct {
	// ID is the blueprint id and equals the directory name (e.g. "nginx-vhost").
	ID          string
	DisplayName string
	Version     string
	Description string
	Category    string
	// OutputPathTmpl, e.g. "/etc/nginx/conf.d/{domain}.conf", must contain at
	// least one {param} placeholder; rendering substitutes blueprint parameters.
	OutputPathTmpl string
	ReloadService  string
	// RequiredTools are verified on the system by the plugin before apply.
	RequiredTools []string
}

// BlueprintManifest is the deserialized form of manifest.json.
//
// Fields map one-to-one to the JSON keys of manifest.json in the blueprint directory.
type BlueprintManifest struct {
	ID             string   `json:"id"`
	DisplayName    string   `json:"display_name"`
	Version        string   `json:"version"`
	Description    string   `json:"description"`
	Category       string   `json:"category"`
	OutputPathTmpl string   `json:"output_path_template"`
	ReloadService  string   `json:"reload_service"`
	RequiredTools  []string `json:"required_tools"`
}

// ConfirmToken is the type of the confirm_token contract (see the type alias
// in confirm_token.go; the actual type lives in the confirmation package).
//
// A single-use confirmation token: the user must provide it before apply, and
// it is verified together with plan_id.

// New constructs a Blueprint from the manifest and validates it. RequiredTools
// is copied so later caller mutation of the manifest cannot affect the built
// instance.
func New(m *BlueprintManifest) (*Blueprint, error) {
	b := &Blueprint{
		ID:             m.ID,
		DisplayName:    m.DisplayName,
		Version:        m.Version,
		Description:    m.Description,
		Category:       m.Category,
		OutputPathTmpl: m.OutputPathTmpl,
		ReloadService:  m.ReloadService,
		RequiredTools:  append([]string(nil), m.RequiredTools...),
	}
	if err := b.Validate(); err != nil {
		return nil, err
	}
	return b, nil
}

// Validate checks required fields (non-empty ID / Version / RequiredTools) and
// the output path template placeholder constraint (at least one non-empty
// {param}); any violation is rejected (fail-closed).
func (b *Blueprint) Validate() error {
	if b == nil {
		return errors.New("blueprint: 蓝图为空(nil)")
	}
	if b.ID == "" {
		return errors.New("blueprint: 蓝图 ID 不能为空")
	}
	if b.Version == "" {
		return errors.New("blueprint: 蓝图版本不能为空")
	}
	if len(b.RequiredTools) == 0 {
		return errors.New("blueprint: 蓝图必需工具列表不能为空")
	}
	if !hasParamPlaceholder(b.OutputPathTmpl) {
		return errors.New("blueprint: 输出路径模板必须含至少一个 {param} 占位符")
	}
	return nil
}

// hasParamPlaceholder reports whether the path template contains at least one
// non-empty {param} placeholder.
//
// "{domain}" and "{domain}.conf" both match; the empty placeholder "{}" is
// invalid (no parameter name to substitute), and a "{" with no "}" or an empty
// template is treated as absent.
func hasParamPlaceholder(tmpl string) bool {
	for i := 0; i < len(tmpl); i++ {
		if tmpl[i] != '{' {
			continue
		}
		if j := strings.IndexByte(tmpl[i+1:], '}'); j > 0 {
			return true
		}
	}
	return false
}
