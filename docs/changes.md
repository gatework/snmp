# 单设备变更与异步审批

`Device.Changes()` 负责规划、执行和读回。每份计划只对应一台设备的一个管理上下文。**计划格式仍为 v4，写策略升至 4.3。** v1 至 v3 以及策略 4.0、4.1、4.2 下生成的所有 v4 计划和审批均已失效。即使只改端口别名也要重新规划并审批。原始 JSON 改版本号或重算摘要不能完成迁移。计划版本和 SNMP 协议版本各自独立。

## 升级到策略 4.3

升级规划端、审批端和执行端后，清空待执行的旧批准，保留旧记录供审计。旧计划会被新版解析、执行和独立核验拒绝。对可能已部分执行的变更，应先只读核查现场，再决定后续意图。将设备的真实结果与历史记录分开对账。

**RapidCity 带标签成员。** `SetTaggedVLAN` 添加和移除成员时都要核实该 VLAN 的出口标签模式。选择性打标签时还须读取当前 PVID，移除时始终保护 PVID。模式 2 会去除所有标签，不能生成带标签成员计划。模式 1 需要实际读到 `rcVlanPortUntagDefaultVlan` 标志。审批后依赖的模式或 PVID 变化会阻止 SET。

**HP 带标签成员。** `layer2.hp` 添加带标签成员时须确认目标桥端口的静态无标签位为零。读回和独立核验也会检查这张位图。若设备写入后将目标变成无标签成员，按 `ErrChangeUnverified` 和 `NeedsReconciliation` 处理，不能自动重试。

**HP 接入 VLAN 需要无标签证据。** `layer2.hp` 的 `SetPortVLAN` 只接受允许无标签帧的端口。规划时须能读取目标 VLAN 的出口和无标签位图。任一位图过短，或端口在无标签位图中存在但不属于出口成员，均拒绝规划。只接收带标签帧的端口仍可单独规划受支持的 `SetTaggedVLAN` 加入操作。

**Arista 接入 VLAN 暂停写入。** `layer3.arista` 原方案仅设置并验证入口 PVID，不能证明目标 VLAN 的出口成员关系和无标签状态。该驱动的 `SetPortVLAN` 返回 `ErrUnsupported`，也未开放 `SetPVID`。端口别名等其他已授权能力继续生效。可在只读连接上取得分项事实。

```go
func inspect(ctx context.Context, d *snmp.Device) (snmp.Sample[snmp.AccessVLAN], error) {
    return d.Switching().AccessVLAN(ctx, 42, 100)
}
```

先验证 `dot1dBasePortIfIndex` 完整且映射唯一。`Port` 是桥端口号，`PVID` 按桥端口取值，`StaticEgress` 和 `StaticUntagged` 分别取 VLAN 100 对应位图的第 `Port-1` 位，最高位优先。每项都要检查 `State`，缺失不能解释成 `false`。位图过短或无标签位与出口位矛盾会返回部分结果及错误。即使三项一致，也只证明静态配置，实际转发仍受动态成员、STP、策略等影响。

恢复该写入前，需按型号和固件补齐授权录制，确认映射、旧成员处置、目标出口及无标签位、非目标位不变、切换顺序和失败后独立读回。其他驱动继续使用各自的协议语义，详见[授权矩阵](design.md)。

## 怎样判断一个实例确实缺失

在 RapidCity 创建或删除 VLAN 时，行不存在、整列不可见和读取失败有不同的运维含义。判断依据是请求的确切实例及保留下来的 SNMP 例外类型。

| 观测 | 允许的判断 |
| --- | --- |
| `noSuchInstance` | 目标实例缺失，可参与缺失前提或删除读回的判定。其他前提仍需逐项核验 |
| `noSuchObject` | 对象不受支持或不可见。拒绝依赖该缺失的规划及写前准备。独立验证返回 `Uncertain`，应保留对账记录 |
| 超时、取消、混合错误或显式类型矛盾 | 不足以证明缺失。保留错误，等待可验证的状态 |
| SNMPv1 或旧录制的无标签缺失 | 沿用原有缺失语义。自定义读取器应保存例外的 BER 标签，避免丢失区分依据 |

校验同时覆盖设备身份、映射表和只读前置字段。例如 HP 桥口映射声明为 INTEGER，返回相同数字的 Counter32 或 Gauge32 仍会阻止写入。新录制应保留显式 BER 标签。旧录制没有该信息，仍执行已有的业务值检查。见[前置条件测试](../internal/change/evidence_test.go)和[缺失与读回测试](../internal/change/verify_test.go)。

## 连接与设备身份

| 调用方式 | 可用操作 |
| --- | --- |
| `snmp.Open(ctx, cfg)` 或 `snmp.Dial(ctx, cfg)`，默认只读 | `Plan`、`Verify` |
| `snmp.Open(ctx, cfg)` 或 `snmp.Dial(ctx, cfg)`，显式设置 `cfg.AllowWrite = true` | `Plan`、`Execute`、`Verify` |
| `New`、`Wrap`、回放、临时上下文视图 | 只读查询，不能作为受管变更目标 |
| `snmp.ParsePlan(data)` | 离线解析，不需要客户端 |

规划端和执行端可使用不同凭据。两端必须绑定同一目标、端口、设备 ID、管理上下文、设备驱动、目录版本和写入策略版本。建议两端都提供 `snmp.WithDeviceID("asset-42")`，上层负责核实设备与资产的对应关系。未指定时，库使用目标、上下文和 `sysObjectID` 派生 ID，无法区分同地址、同型号的替换设备。

SNMPv1/v2c 使用非秘密的 `Config.ContextID`。若通过 community 区分 VLAN，分别为各上下文分配逻辑 ID，禁止把凭据存入 ID。SNMPv3 使用 `Config.V3.ContextName`。跨上下文变更需要上层按授权分别建立受管连接。

`Dial` 初始只提供标准能力。厂商操作需要规划端和执行端分别调用 `client.Discover(ctx)` 并核对驱动。`Open` 自动完成发现，沿用相同的写入开关。只有读取驱动与原生变更策略独立选出的驱动一致时才允许进入变更流程。身份冲突、仅靠扩展读取推断出的驱动或重新识别失败后的回退视图会拒绝规划、执行及核验。重新发现后旧设备视图不可执行变更，同一客户端的发现、规划、执行及核验相互排斥。遇到过期视图或并发冲突立即返回 `snmp.ErrChangeConflict`。

发现时缺少 `sysObjectID` 的视图只提供查询。已发现设备在首次规划时将实时 `sysObjectID` 与发现时的值比对，发现不一致时停止解析并返回 `snmp.ErrChangeConflict`。执行端在消费审批前先比对当前视图与计划中的型号，独立核验也检查这一绑定。若设备被替换，应重新识别、规划并审批。

## 规划与导出

`Plan` 读取实时前置条件，不会发送 SET。下面的示例将两个直接写入项放入同一个 PDU。

```go
func propose(ctx context.Context, reader *snmp.Device) ([]byte, error) {
    plan, err := reader.Changes().Plan(ctx,
        snmp.SetName("edge-01"),
        snmp.SetPortAlias(42, "uplink"),
    )
    if err != nil {
        return nil, err
    }
    return json.Marshal(plan)
}
```

直接映射到单个 MIB 对象的操作可合并，最多 32 项。需要表关联、位图修改或多步切换的操作必须单独规划。任一请求无效、同批目标重复、必要原值不可读或整份计划没有变化，都会导致规划失败。名称和别名按 UTF-8 字节数校验，并受对象定义约束。

| 业务 | 构造函数 | 目标和参数 |
| --- | --- | --- |
| 设备信息 | `SetName`、`SetContact`、`SetLocation` | 系统文本 |
| 接口管理 | `SetPortAlias`、`SetPortName`、`SetPortAdmin` | `IfIndex`，分别配置 IF-MIB 别名、厂商端口名称和管理状态 |
| 速率与双工 | `SetPortSpeed`、`SetPortDuplex` | `IfIndex`，速率单位为 Mbps，0 请求自动协商。双工使用 `AutoDuplex`、`HalfDuplex`、`FullDuplex` |
| 多介质接口 | `SetMediaSpeed`、`SetMediaDuplex` | `MediaKey{Interface, Index}`，显式选择一个 MAU |
| VLAN 成员 | `SetPortVLAN`、`SetPVID`、`SetUntaggedVLAN`、`SetTaggedVLAN` | `IfIndex` 与 `VLANID`，分别控制接入 VLAN、入口 PVID、原生 VLAN 和带标签成员。带标签成员的最后一个参数表示是否加入 |
| VLAN 管理 | `CreateVLAN`、`DeleteVLAN`、`SetVLANName` | `VLANID` 有效范围为 1 到 4094，创建和重命名另需名称 |
| 供电 | `SetPower`、`SetPortPower` | 前者按 PSE 组号和端口号选择，后者按 `IfIndex` 选择 |
| 资产 | `SetEntityAlias`、`SetAssetID` | `entPhysicalIndex` 与组件别名或资产编号 |
| CDP | `SetCDP`、`SetCDPInterval`、`SetCDPHoldTime` | 全局开关、通告间隔 5 到 254 秒、保持时间 10 到 255 秒 |

构造 `Change` 不访问设备。可用 `change.Intent()` 查看参数。审批端可用 `snmp.ChangeAction` 区分操作，例如 `snmp.ActionAddTaggedVLAN` 和 `snmp.ActionRemoveTaggedVLAN`。具体设备允许的操作由[驱动授权表](../internal/change/grants.go)和[设备清单](../internal/change/policy.go)决定。所有目标使用内置目录中的 `MODULE::object` 定义，检查访问属性、完整索引、编码类型、枚举与取值范围。写入只依赖内置目录版本和原生设备驱动。`WithCatalog`、`WithLibrary` 及动态业务规则均不能改变写入身份、前置条件或授权范围。没有授权规则的操作返回 `snmp.ErrUnsupported`。

### 审阅动态目标

直接写入的对象与实例由业务参数唯一决定，`plan.Resolution()` 返回的第二个值为 `false`。厂商解析计划返回一份独立的 `ChangeResolution`。可检查解析器 `Resolver`、实际分支 `Branch`、各映射表的相关行 `Tables` 以及只读前置条件 `Fields`。位图操作还记录从零开始的 `Bit`。Q-BRIDGE 使用桥端口减一，RapidCity 使用接口索引，VTP 使用 VLAN 在 1024 位分段中的偏移量。所有实际写入实例及原值仍由 `Steps()` 给出。

`ParsePlan` 在内存中以这些证据重新运行已审查的厂商策略，逐项比对解析分支、映射、写入步骤和必要后置条件。缺少证据、位图有非目标位变化、遗漏 HP 或 Extreme 桥分支的出口或无标签成员关系均拒绝导入。CLI 和 MCP 可调用 `snmp.ParsePlanContext(ctx, data)` 以便在离线回放期间响应请求取消。离线审阅只能检查内部一致性。实际设备的最新状态仍由执行时的完整重建和独立核验确认。

### 端口目标如何确定

C1900 双工和端口名称按 `IfIndex` 规划。若 `swPortIfIndex.3 = 42`，应传入 `42`。计划会记录交换端口 3 的目标实例。查不到映射、映射冲突或遍历中断时拒绝规划。

C4000 和处于对应模式的 C6500 使用 MAU-MIB。单个接口仅有一个 MAU 时可直接传入 `IfIndex`，即使唯一的 MAU 编号是 2 也会正确选中。存在多个 MAU 时必须明确选择。可先通过 `device.Ports().Media(ctx)` 获取 `MediaKey`。

```go
func changeMedium(ctx context.Context, device *snmp.Device) (snmp.Plan, error) {
    key := snmp.MediaKey{Interface: 42, Index: 2}
    return device.Changes().Plan(ctx, snmp.SetMediaDuplex(key, snmp.FullDuplex))
}
```

介质编号 0 无效。修改双工时保留原速率，修改速率时保留原双工。无法确认另一维配置时拒绝规划。强制设置介质时需要同时满足默认介质类型和自动协商关闭两个条件。若其中一项原本已经满足，计划只写另一项，将无需变更的条件记入 `Effects()`，在发送前、发送后和最终核验时检查。关闭自动协商前还会复查上一步设置的 `ifMauDefaultType`。如果介质类型已经改变，第二步保持 `ChangePending`，不发送 SET。

每个动态目标都在每批发送前、每批读回、多批次最终读回及独立核验时重新核对。即使原 OID 的值符合预期，也必须确认它仍属于已批准的目标。映射表须完整遍历，目标缺失或新增第二个匹配项都会导致冲突。若本批读回时发现目标变化，本批记为 `ChangeUncertain`，错误同时匹配 `ErrChangeConflict` 和 `ErrChangeUnverified`，后续步骤停止。

多步操作按已完成阶段核验。Extreme 封装分支允许计划内的接口堆栈关系增删，HP4000 和 Foundry 允许计划内的成员行转换。HP 桥口迁移会在移除旧成员之前验证新 PVID、目标 VLAN 的出口及无标签成员关系，最终读回和独立核验也要求两张位图均符合计划且非目标位未变。RapidCity 先添加新成员，再移除旧成员，最后切换 PVID。移除之前会复读 PVID，只有仍指向原 VLAN 才可继续。已在目标 VLAN 的接口也要经过这项检查。已确认的步骤保留历史结论，即使稍后独立的最终核验失败。

RapidCity 初次规划 `SetPortVLAN` 时，如果 PVID 已是目标 VLAN，仍要确认成员关系和端口模式。证据齐全且目标已满足时返回 `snmp.ErrAlreadySatisfied` 和空计划。先用 `errors.Is(err, snmp.ErrAlreadySatisfied)` 处理该结果，再判断 `snmp.ErrChangeConflict`，因为前者也匹配后者。此时无需审批或执行。审批后重查发现目标已经变化仍按冲突处理，不能据此确认原计划成功。

其他厂商也保留各自的身份和顺序约束。例如 VTP 在同一 PDU 内先校验序列号再更新位图，HP4000 按设备 VLAN 编号迁移成员，Extreme 区分封装接口和桥口，RapidCity 在调整 PVID 前检查成员和标签模式。S3000 的分区状态无法可靠表达布尔管理状态，因此拒绝 `SetPortAdmin`。

## 分离审批与执行

1. 规划端传递 `json.Marshal(plan)` 生成的完整数据。计划不包含会话凭据，仍可能含设备名称、端口说明、原始配置和目标地址，应限制访问。
2. 审批端离线调用 `snmp.ParsePlan(data)`，核对 `Version()`、`DeviceID()`、`Target()`、`Scope()`、`ObjectID()`、`DriverID()`、`CatalogVersion()` 和 `PolicyVersion()`。
3. 使用 `Requests()` 审查业务意图，使用 `Steps()` 审查每批的限定对象、实例、原值、发送值和预期读回。`Effects()` 列出需要核验的间接影响或必须保持的介质配置。以上访问器返回独立副本。
4. 上层将审批记录与 `plan.Digest()`、授权主体、目标、权限、有效期和消费状态绑定。摘要覆盖随机计划 ID、前置条件摘要及上述内容。重新规划同一业务也会产生新摘要。
5. 执行端重新解析原始数据，传入审批系统签发的 `Approval` 和实现 `ApprovalVerifier` 的回调。回调应校验审批来源、主体、权限、有效期和摘要，并原子消费一次性批准。回调返回 `nil` 才允许继续。`Approval.Reference` 只存非秘密的审批编号。

```go
func apply(ctx context.Context, writer *snmp.Device, data []byte,
    approved snmp.Approval, verify snmp.ApprovalVerifier,
) (snmp.ChangeResult, error) {
    plan, err := snmp.ParsePlanContext(ctx, data)
    if err != nil {
        return snmp.ChangeResult{}, err
    }
    return writer.Changes().Execute(ctx, plan, approved, verify)
}
```

`ParsePlan` 接受原始 JSON 或仅调整缩进的同一表示，拒绝重复键、未知键、版本或摘要不符、策略外目标和超过 1 MiB 的输入。跨进程传递时保留键顺序及字符串转义。`json.Unmarshal(data, &plan)` 使用相同校验，失败时接收者保留原值。务必先检查错误。

摘要可以重算，不能单独用于授权。库不跨进程保存审批消费状态。执行前后端需独立维护可信的审批记录。执行端在授权前后核对设备绑定，批准后读取实时状态并重建计划。即使此时因状态漂移而停止，批准也可能已被消费。

## 失败处理与核验

各阶段共享请求预算，每次复查和读回使用新采样。发送前按正常执行路径预留本次读回、后续准备检查和 SET、阶段读回、目标映射以及最终核验所需的最低请求数。每次映射遍历按刚刚读到的全表行数和每包最大返回行数计算，包含一次越过表尾的探测。SNMPv1、C1900 等 GETNEXT 路径每行一包再加一包。GETBULK 以全表行数整除每包上限再加一包。预算不足时本批保持 `ChangePending`，不发送 SET。后续步骤的实际发送、表增长和额外分页会继续消耗预算。超时、传输错误、取消、未确认或前置冲突都会停止后续写入。多个 PDU 没有原子性保证，库不自动重发 SET，也不执行回滚。

始终同时检查返回的 `error` 和 `ChangeResult`。进入执行阶段后，`Steps` 顺序与计划一致，`Steps[i].Attempted` 标明是否已尝试发送。审批或设备绑定校验失败可返回零值结果。

`Final` 单独表示整个业务目标的状态。进入执行后，第一次发送之前为 `ChangePending`，所有最终条件确认时为 `ChangeVerified`。已尝试发送但无法确认整体效果时为 `ChangeUncertain`，且 `NeedsReconciliation` 为真。即使各批都已读回成功，必要后置条件失败仍需要对账。独立 `Verify` 返回 `Final` 和最终读回，保留空的 `Steps`，不推断发送历史。

| 状态 | 含义 |
| --- | --- |
| `ChangePending` | 此步骤尚未尝试发送 |
| `ChangeSatisfied` | 前一步已使该步骤的目标值生效，跳过发送 |
| `ChangeVerified` | 读回与预期一致，即使响应丢失也保留传输错误 |
| `ChangeUncertain` | 已尝试发送，无法确认读回符合预期 |

可使用 `errors.Is` 区分 `ErrInvalidChange`、`ErrApproval`、`ErrChangeConflict`、`ErrChangeUnverified` 和传输错误。无法确认时保留原计划及结果，用新的请求上下文调用 `device.Changes().Verify(ctx, plan)`。该操作只核验最终状态，不发送 SET。`Readback` 中的 `UnknownKind` 表示未取得可靠结果，`Missing` 表示实例缺失。读回和历史步骤的值相互独立。

## 离线回归

CLI 审阅样本 `cmd/snmp/testdata/alias.json` 由合成读取器生成，使用保留示例域名、设备 ID `edge-01` 和固定样本标识，不能用于真实审批。常规测试会验证样本与当前目录和策略的一致性。目录或策略发生已审查的变化后，可显式更新样本。

```sh
GOWORK=off GOPROXY=off go test -mod=vendor ./internal/change -run TestReviewFixture -args -update-review-fixture
```

运行变更回归测试。

```sh
GOWORK=off GOPROXY=off go test -mod=vendor -race -shuffle=on ./internal/change ./internal/driver .
```

回归使用脱敏或合成数据、内存读写器和本机环回代理。覆盖策略授权、索引冲突、映射漂移、版本拒绝、审批并发、预算不足、响应丢失和读回失败。未验证真实设备固件行为。
