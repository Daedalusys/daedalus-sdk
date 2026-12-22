# daedalus-sdk — Knowledge Base

**Generated:** 2026-09-21
**Repo:** `github.com/Daedalusys/daedalus-sdk` (Go module, single root)
**Siblings:** `../daedalus-core/` (Daedalusys, runtime + image), `../daedalus-plugins/` (6 capability plugins)

## OVERVIEW
Daedalus SDK 仓根 = 四层结构中的 **SDK 层**(决策 23/24 + 25)。
15 个安全核心包(11 个从 `daedalus-core/internal/` 迁出)+ slot 词汇包 +
SecretProvider/MemoryProvider contract 包(daedalus-sdk#2 填实)+ 3 个 Provider/Slot 占位目录 +
2 个编排器裁决迁入包(`state/` `dirs/`)。**公开 contract 仓**:包是顶级包,可被外部模块 import;
失去 Go 编译器"同模块限可见"防护,威胁模型见下段。

## STRUCTURE
```
daedalus-sdk/                          # module github.com/Daedalusys/daedalus-sdk
├── audit/         # 哈希链审计库 (Python 金样字节级兼容)
├── confirmation/  # 通用单次性确认令牌 (confirm_token 契约缝; blueprint/disk-clean/organize 共用)
├── policy/        # policy.toml 严格加载 (ErrNotFound 哨兵 / Default / ALLOW_COMMANDS REPLACE)
├── autonomy/      # AI agent 受控变更的档位表 (作用域寻址 / 严格加载 / 出厂预设 / 三档判定)
├── grant/         # 变更条子的严格解析 / 签发者授权判定 / 用量记账 (单向依赖 autonomy)
├── pending/       # 第三档人工闸门的跨仓线上契约 (待办/批准形状 / 严格解析 / id 派生 / argv 指纹)
├── sandbox/       # Landlock 自加约束(能力服务器启动时给自己套路径约束)
├── pathguard/     # fs 路径校验 (读 ValidatePath + 写二档 ValidateWritePath)
├── shellpolicy/   # 16 命令 / 4 bin 目录 / 路径规则权威实现
├── pkgquery/      # dnf/rpm 只读查询 (rpm 优先 / dnf repoquery 兜底)
├── sysinfo/       # os-release / cpuinfo / meminfo / 网络只读探测
├── plugin/        # manifest schema + Pack/Extract/Verify/VerifyDir (zip-slip 九道防线)
├── objectmodel/   # 对象模型 schema 单一事实源 (Kind 封闭枚举 8 类 + spec/status 信封)
├── i18n/          # locale 文件 + t(key, ...args) 翻译基础设施
├── blueprint/     # 蓝图 schema 校验 + 渲染 (jsonschema-go 预编译)
├── version/       # 版本常量与构建信息
├── state/         # state.jsonl 追加式观测缓存 (todo 6 迁入)
├── dirs/          # state/tx 根路径统一解析链 (todo 6 迁入)
├── slot/          # Provider/Slot 共享词汇 (swappability Level 枚举, sdk#2)
├── secretprovider/  # SecretProvider contract 已钉 (#33 + #34; 语义见 docs/provider-slot.md)
├── memoryprovider/  # MemoryProvider contract 已钉 (#29; 语义见 docs/provider-slot.md)
├── modelprovider/   ← Provider/Slot 占位 (#31 prompt cache)
├── agentprovider/   ← Provider/Slot 占位 (未来 agent)
└── transportprovider/  ← Provider/Slot 占位 (MCP stdio/HTTP/A2A)
```

## WHERE TO LOOK
| Task | Location | Notes |
|------|----------|-------|
| 哈希链审计实现 / 金样向量 | `audit/` | Python 金样字节级兼容;`testdata/golden.jsonl` 重放 |
| 单次性确认令牌 | `confirmation/` | `GenerateConfirmToken` / `VerifyConfirmToken`;15 分钟过期;blueprint 薄包装保留 |
| 策略加载与默认值 | `policy/` | 三点防漂移链:policy.toml ↔ `policy.Default()` ↔ shellpolicy/pathguard 常量 |
| fs 路径白名单边界 | `pathguard/` | 防 `/home` 匹配 `/home2` (前缀边界 + realpath);写二档 `ValidateWritePath` 额外拒写只读系统目录 + 敏感文件 |
| Shell 白名单与 argv 规则 | `shellpolicy/` | 16 命令 / 4 bin 目录;拒绝参数表 `DeniedArgs` + `ValidateArgs`;outcome 词表;`RegisterBlueprintsPostCheckSource` 钩子 |
| 插件 manifest + zip 打包 | `plugin/` | schema 校验 + zip-slip 九道防线 + checksums 注入 |
| 对象模型类型 + Kind 注册 | `objectmodel/` | `Kind` 封闭枚举 + `kindRegistry`;新增 Kind 三步走 |
| 蓝图 schema + 渲染 | `blueprint/` | jsonschema-go 预编译 + confirm_token(15 分钟过期) |
| 观测态追加缓存 | `state/` | `state.jsonl` 行形 `StateEntry`;派生缓存,与审计链分离 |
| 根路径解析链 | `dirs/` | state/tx 根路径统一解析 (DynamicUser 命名空间隔离) |
| AI agent 档位表与危险名单 | `autonomy/` | 出厂预设(`podman:start:*` 为 auto,降档条件=action=start + 已启用 + 未运行 + 属性已知;`podman:stop:*` 仍 confirm)/ 严格加载 / 三档判定;kind 维度名单入口 `Attributes.Kind` + `Config.DenyNamesByKind` |
| Landlock 自加约束机制 | `sandbox/` | 规则解析 / ABI 分档(tsync vs reexec) / 施加 / 约束自检;Linux-only;只约束**调用进程** |

## CODE MAP

| Symbol / Component | Location | Role |
|--------------------|----------|------|
| `audit.Hashtx` / `audit.Append` | `audit/hashtx.go` | sha256 链 + syscall.Flock (LOCK_UN before Close via defer LIFO) |
| `audit.Verify` / `audit.Scan` | `audit/verify.go` `audit/scan.go` | 哈希链验证 / 扫描 |
| `confirmation.ConfirmToken` / `GenerateConfirmToken` / `VerifyConfirmToken` | `confirmation/token.go` | 单次有效确认令牌;TTL=15 分钟;blueprint / disk-clean / organize 共用契约 |
| `policy.Load` / `policy.Default` | `policy/policy.go` | 严格加载 / 缺失默认 fail-closed 拒启(回退 Default 需 `DAEDALUS_POLICY_MODE=development` opt-in,drift-tested 一致);含 `[confirmation]` + `[diskclean]` 段 |
| `shellpolicy.AllowCommands` | `shellpolicy/allow.go` | 16 命令权威实现;CLEAN_ENV + 30s + rc 126/124 |
| `shellpolicy.ValidateArgs` / `DeniedArgs` / outcome 词表 | `shellpolicy/shellpolicy.go` | 按命令拒绝参数表(journalctl `-f`/`--follow` 会挂住)+ 取值非路径的选项豁免表(`journalctl -g`/`--grep` 是正则,含 `/` 也不当路径);outcome 四态 wire 契约(Go 插件 ↔ copilot `exec.ts`) |
| `pathguard.ValidatePath` / `pathguard.ValidateWritePath` | `pathguard/pathguard.go` | 读档校验(ALLOWED_DIRS 前缀 + realpath 防逃逸);写档二档额外拒写只读系统目录(`/proc`/`/sys`/`/boot`/`/usr`/`/etc`/`/var/lib/rpm`)+ 敏感文件通配(`/etc/shadow`/`/etc/passwd`/`/etc/sudoers*`/`/etc/pam.d/`)+ 强制完整 realpath |
| `plugin.Manifest` / `plugin.Pack` | `plugin/manifest.go` `plugin/pack.go` | 规范化自摘要 + 逐条目 sha256 + zip-slip 防线 |
| `objectmodel.Resource` / `Kind` / `AllKinds` | `objectmodel/objectmodel.go` | 三字段元组 (kind/name/desired_state);Kind 封闭枚举 8 类 + 漂移金丝雀锁 |
| `objectmodel.Object` / `Metadata` / `Condition` / `OwnerReference` / `Finalizer` | `objectmodel/envelope.go` + `objectmodel/validate.go` | spec/status 信封(全字段:UID / ResourceVersion / OwnerReferences / Finalizers);`Resource.Object()` 与 `ServiceState.Object()` 双投影;writer `BumpGeneration` / `SetLabel` / `SetAnnotation` / `AddFinalizer` / `RemoveFinalizer`,reader `MatchLabels` / `FilterByLabels` / `HasLabel`,校验 `Metadata.Validate` / `Object.Validate`(sdk#1 P3);`internal/controller` 的同名类型是本包别名 |
| `blueprint.Registry` / `blueprint.ConfirmToken` | `blueprint/registry.go` `confirm_token.go` | 蓝图加载 + 一次性消费令牌 |
| `state.Append` / `state.StateEntry` | `state/state.go` | state.jsonl 追加;payload 序列化为 `objectmodel.ServiceState` |
| `dirs.State` / `dirs.Tx` | `dirs/dirs.go` | state/tx 根路径解析 |
| `autonomy.Config.Classify` / `autonomy.Default` | `autonomy/classify.go` `autonomy/config.go` | 三档判定顺序(deny → 域闸门 → 未知属性 → 用户规则 → 出厂预设 → 兜底);kind 维度名单只加不减,`Attributes.Kind` 空值或未配置的 kind 不套用任何 kind 名单 |
| `sandbox.Apply` / `sandbox.Enforced` | `sandbox/sandbox.go` `sandbox/marker.go` | 能力服务器启动时套内核级路径约束;`reexec` 用「标记 + 行为级自检」防伪造标记绕过 |

## CONVENTIONS
- **注释语言(强制)**:本仓全部 `.go` 源文件、测试文件注释**必须英文**。标识符 / 字符串字面量 / API 协议字段(JSON 键 / HTTP 头 / 系统命令 / URL)保留英文。文档(`.md`)保持中文。
- **注释门禁**:由 `daedalus-core` 仓的 `tests/ci/comment-language.sh` 统一守四仓(扫 `.go`/`.sh`/`.ts`/`.yml` 的注释行)。允许清单已清零(`BASELINE_MAX=0`),四仓任一处出现中文注释即红;heredoc 体、跨行引号字符串与字符串字面量里的文本不算注释,不受约束。**本仓 CI 亦自查**:检出钉住的 core 提交跑 `--only daedalus-sdk`(core CI 扫的是 sdk 的钉版 tag,不是 main —— 只有本仓自查才能在 PR 阶段就拦下中文注释;钉住的提交见 `test.yml` 的 `CORE_GATE_SHA`)。结构门禁(文件行数上限)同款自查,同一钉住提交。
- **注释取舍尺子**:该留 = why(为什么这么做 / 为什么不能那么做)、证据型 why(实测日期、run id、issue 号、错误原文)、不变量(invariant);该删 = 只写 what(复述代码)、现状陈述、进度痕迹(计划编号 / 轮次 / 阶段)、精确行号引用(`foo.go:123`)、与代码矛盾或相邻文件重复。
- **金样向量**: `audit/testdata/golden.jsonl` 是哈希链字节级参考;新增序列化模式必须重放,微秒 == 0 的 isoformat 怪癖必须保留。
- **三点防漂移链**: `policy.toml ↔ policy.Default() ↔ shellpolicy/pathguard 常量` 任何一处修改必须同步更新另外两处,跑 `policy` 包的 drift 测试钉死。
- **危险名单的 kind 维度**: `policy.toml [fleet].high_risk_tasks` / `high_risk_containers` 是**可选**列表(空列表 = 该 kind 没有高危对象,是新能力缺席而非既有边界被削弱,故不进 `requireList` 必填集),按 kind 生效(timer 名不会牵连 service / container);`high_risk_services` 维持扁平前缀语义,对所有 kind 生效。autonomy 侧对应 `Attributes.Kind` + `Config.DenyNamesByKind`,由消费方(tx MCP)填充,档位表文件格式(`fileConfig`)不承载该维度。
- **Copilot 冻结副本**: `policy.ts`(在 Daedalusys `plugin/copilot/`)是 shellpolicy 的 TypeScript 冻结副本;改一侧必改另一侧,跨语言契约由 `tests/deno/shellpolicy_contract.test.ts`(在 Daedalusys 根)钉住。
- **跨仓 dev 桥**: `daedalus-sdk/go.work.example` (`use ( . )`) 是单仓 clone 的兜底;三仓平级 clone 时由 `../daedalus-core/go.work` 解析优先于各仓 `replace` 指令。
- **不产二进制 / 不产镜像**: 本仓只产 Go 包;无 `cmd/`、无 `bin/`、无 Dockerfile 链。打包/安装由 `daedalus-core` 的 `just plugin-pack` + 各插件仓完成。
- **禁止注释引用计划编号**: `todo N` / `决策 N` / `oracle review` / `round-N` 等进度信息写 commit message 或 `.omo/plans/`,不进源码注释。
- **注释只写 why,不写 what**: 代码可自解释处不加注释。
- **单文件注释密度软上限 ~15%**: 后续可接 CI 门禁。
- **跨仓/跨语言对齐注释不写精确行号**: `py:43-53` 这类行号会腐烂,只写行为语义。
- **文件头 ≤8 行**: 一句 what + 关键 invariant + 指回 README/AGENTS 的链接。

## Security surface / threat model

**威胁面增量(明确)**。`policy` / `shellpolicy` / `pathguard` / `audit` 等包从 `daedalus-core/internal/` 迁出后变为顶级包,公开可被 import。失去"同模块限可见"防护后:
- 可绕过 policy 加载流程直接构造 `policy.Default()`,或 import `shellpolicy`/`pathguard` 常量自行拼装"看起来合法"策略对象;
- 可 import `audit` 手搓哈希链格式直写审计文件,绕开 `LogAudit` 单一实现(链断裂/序列化漂移风险);
- 可借 SDK 包探测策略形状,为后续攻击做准备。

**补偿控制(运行时侧,core 仓守)**。SDK 包本身不做运行时防护——防护在**消费方进程的 systemd 沙箱**上:`DynamicUser=yes` + `ProtectSystem=strict` / `ReadOnlyPaths=/opt/daedalus/shared/policy.toml` + `daedalus-*.service.d/landlock.conf` (seccomp 白名单 + `MemoryDenyWriteExecute=yes`)。审计写入的唯一合规入口就是本包 `audit.LogAudit`(哈希链单一实现,Go 侧进程内调用);非 Go 写入方经 core 仓 `daedalus-audit` CLI 桥接(其内部同样落 `LogAudit`);手搓链格式/绕过本包直写文件禁止。

**trade-off 立场**: SDK 路线 = 公开 contract(否则 SDK 不可用)。issue #46 决定走 SDK 路线 = 接受此 trade-off。安全边界从"编译器强制"转移到"运行时沙箱强制",由下游使用方承担。

## ANTI-PATTERNS (THIS REPO)
- **NEVER** 手搓哈希链格式或绕过本包直写审计文件 — Go 侧唯一合规写入口是 `audit.LogAudit`;非 Go 写入方经 core 仓 `daedalus-audit` CLI (`--identity/--tool/--args/--outcome/--log-path`) 桥接,不得在 SDK 之外另立第二套写入实现。
- **NEVER** 修改 `shellpolicy` / `pathguard` / `policy` 常量而不联动 `policy.Default()` 与 policy.toml(三点防漂移测试会拒)。
- **NEVER** 让 SDK 包绕过 policy 加载流程 — 必须经 `policy.Load` / `policy.LoadOrDefault`。
- **NEVER** 让 SDK 包暴露 `internal/` 防护(已迁出的包就是公开面,不要再加 `internal/` 子目录)。
- **NEVER** 在 Provider/Slot 占位目录(`modelprovider/` 等剩余 3 个)写 Go 代码 — sdk#2 已填实 `slot/` `secretprovider/` `memoryprovider/` 契约;其余等各自 issue 落地,空目录 + README 仍是其合法形态。
- **NEVER** 在 `secretprovider/` / `memoryprovider/` 写 provider 实现、注册表或装配逻辑 — 契约缝·零运行时(镜像 `internal/controller` 先例);实现与接线归消费方 cmd/daemon 构造期。
- **NEVER** 在 `sandbox/` 之外的 SDK 包内做运行时防护(防越界 / 防绕过)— 那是 core 仓 systemd drop-in 的职责;SDK 只定义规则,不强制规则。`sandbox/` 是**唯一例外**:它约束的是**调用方进程自己**(cap 启动时自加约束),不做策略判定、不读 `policy.toml`、不替代 systemd drop-in。

## COMMANDS
```bash
# 全包测试 (含金样向量重放 + 三点漂移链)
cd daedalus-sdk && go test ./...

# 单包测试
go test ./audit/      # 金样向量
go test ./policy/     # 三点漂移
go test ./shellpolicy/
go test ./objectmodel/  # Kind 封闭枚举

# 单仓 clone (无兄弟仓): 启用 go.work
cp go.work.example go.work

# 三仓平级 clone (推荐): core 仓根 go.work 已桥,无需本仓 go.work
# 仓名必须为 daedalus-core / daedalus-sdk / daedalus-plugins (与 go.work 路径对应)

# Lint (与 core 仓共用同一份 .editorconfig / gofmt / golangci-lint)
gofmt -l . && go vet ./...

# 审计链重放
go test -run TestGolden ./audit/...
```

## NOTES
- 本仓与 `daedalus-core` (Daedalusys)、`daedalus-plugins` 经 `go.work` 平级桥接;**单仓发布,跨仓协作**。
- 新增 SDK 包 = 在根加新目录 + 同步更新 README「包索引」表;新增 Kind 必经 `objectmodel/Kind` 常量 + `kindRegistry` + 校验分支 + `policy.toml [objectmodel].enabled_kinds` 三处漂移测试。
- 新增 `objectmodel.Metadata` 字段 = 在结构末尾追加 + `omitempty` + 既有零值金样字面量不动 + `TestObject_GoldenRoundTrip_FullMetadata` 与 `daedalus-core/internal/controller/types_test.go` 的 `TestObject_EnvelopeBytes_MatchSDK` 两侧同步更新(改一处致另一侧编译失败)。
- Provider/Slot 架构(daedalus-sdk#2,原 #42):`slot/` `secretprovider/` `memoryprovider/` 已填实契约(语义事实源 `docs/provider-slot.md`);modelprovider/agentprovider/transportprovider 仍为占位,**请勿在这 3 个目录写 Go 代码**。
- 测试布局: `*_test.go` 随包;`testdata/` 内是金样向量 / 配置文件。
- SDK 公开面**不豁免** `daedalus-core/AGENTS.md` 的 ANTI-PATTERNS 条款(注释语言 / 零 image 残留 / 审计链经 CLI 等)。
- 老仓 `Daedalusys/Daedalusys` 已于 2026-09-21 archived,历史 issue 保留可读;新 issue 一律开在本仓。