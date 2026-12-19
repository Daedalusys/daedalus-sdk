// agent_proto_test.go guards the agent.v1 wire contract: RPC method table and message
// wire round trips. Always through real marshal/unmarshal; round trips only prove
// self-consistency, field numbers/tags must be pinned separately.
// The protocol only carries transport; whether to allow is decided node-side; peer
// implementation see the daedalus-agent repo and AGENTS.md.
package agentv1_test

import (
	"testing"

	agentv1 "github.com/Daedalusys/daedalus-sdk/proto/agent/v1"
	"google.golang.org/protobuf/proto"
)

// AgentService's wire method table must expose the tool-call surface. Guards the proto
// contract itself: deleting an RPC in the service block still compiles the control plane
// but only surfaces at runtime.
func TestAgentService_ExposesToolRPCs(t *testing.T) {
	got := map[string]bool{}
	for _, m := range agentv1.AgentService_ServiceDesc.Methods {
		got[m.MethodName] = true
	}
	for _, want := range []string{"ListTools", "CallTool"} {
		if !got[want] {
			t.Errorf("AgentService 缺少 RPC %s", want)
		}
	}
}

// Input JSON is carried verbatim without structural parsing; after round trip it must be byte-identical.
func TestCallToolRequest_RoundTrip(t *testing.T) {
	in := &agentv1.CallToolRequest{PluginId: "daedalus.shell", ToolName: "shell_exec", ArgumentsJson: `{"command":"df"}`}
	b, err := proto.Marshal(in)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	out := &agentv1.CallToolRequest{}
	if err := proto.Unmarshal(b, out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out.GetPluginId() != "daedalus.shell" || out.GetToolName() != "shell_exec" || out.GetArgumentsJson() != `{"command":"df"}` {
		t.Errorf("往返后字段不一致: %+v", out)
	}
}

// Plugin-reported business errors (is_error=true) and normal results must remain
// distinguishable after unmarshaling. Must go over the wire: if a field number or tag is
// wrong, reading back the Go field just assigned gives a false green.
func TestCallToolResponse_ToolErrorIsDistinguishable(t *testing.T) {
	roundTrip := func(t *testing.T, in *agentv1.CallToolResponse) *agentv1.CallToolResponse {
		t.Helper()
		b, err := proto.Marshal(in)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		out := &agentv1.CallToolResponse{}
		if err := proto.Unmarshal(b, out); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		return out
	}

	ok := roundTrip(t, &agentv1.CallToolResponse{ContentJson: "{}"})
	if ok.GetIsError() || ok.GetContentJson() != "{}" {
		t.Errorf("正常结果往返后失真: %+v", ok)
	}
	bad := roundTrip(t, &agentv1.CallToolResponse{IsError: true, ErrorMessage: "路径越界"})
	if !bad.GetIsError() || bad.GetErrorMessage() != "路径越界" {
		t.Errorf("插件业务错误往返后失真: %+v", bad)
	}
	// Round trips are self-consistent: changing a field number does not make a round trip
	// fail, so wire numbers must be pinned separately. When control plane and agent upgrade
	// separately, moving is_error off 1 is a silent semantic flip.
	if fd := bad.ProtoReflect().Descriptor().Fields().ByName("is_error"); fd == nil || fd.Number() != 1 {
		t.Errorf("is_error 的线上字段号不是 1: %v", fd)
	}
}

// ListToolsResponse is the only response with nested repeated messages; nested type
// index mistakes let marshal pass while decoding into an empty list or a different type;
// package init panics alone cannot catch it.
func TestListToolsResponse_NestedRoundTrip(t *testing.T) {
	in := &agentv1.ListToolsResponse{
		Tools: []*agentv1.ToolDescriptor{
			{
				PluginId:        "daedalus.shell",
				ToolName:        "shell_exec",
				Description:     "执行白名单内的 shell 命令",
				InputSchemaJson: `{"type":"object"}`,
				ReadOnly:        true,
			},
			{PluginId: "daedalus.fs", ToolName: "read_file"},
		},
		AuditSeq: 42,
	}
	b, err := proto.Marshal(in)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	out := &agentv1.ListToolsResponse{}
	if err := proto.Unmarshal(b, out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(out.GetTools()) != 2 {
		t.Fatalf("tools 数量=%d,期望 2", len(out.GetTools()))
	}
	first, second := out.GetTools()[0], out.GetTools()[1]
	if first.GetPluginId() != "daedalus.shell" || first.GetToolName() != "shell_exec" ||
		first.GetDescription() != "执行白名单内的 shell 命令" ||
		first.GetInputSchemaJson() != `{"type":"object"}` || !first.GetReadOnly() {
		t.Errorf("第 0 条工具往返后失真: %+v", first)
	}
	// Order is also a contract: the control plane aligns by index to the node list; misordering mismatches identities.
	if second.GetPluginId() != "daedalus.fs" || second.GetToolName() != "read_file" || second.GetReadOnly() {
		t.Errorf("第 1 条工具顺序或字段错位: %+v", second)
	}
	if out.GetAuditSeq() != 42 {
		t.Errorf("audit_seq=%d,期望 42", out.GetAuditSeq())
	}
}
