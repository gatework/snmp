# 单设备关联与工具契约

多台设备共用同一个查询时，参见[批量采集与对账](batch.md)。单台设备直接使用已取得的视图。

## 从业务问题选择读取范围

| 需求 | 传给 `device.Collect(ctx, q)` 的选择 | 结果 |
|---|---|---|
| 设备清单 | `Inventory: &snmp.InventoryQuery{Entities: true}` | `Inventory().System()`、`Identity()`、`Entities()` 和 `Ports()` |
| 端口详情 | `Ports: &snmp.PortQuery{State: true, Neighbors: true}` | `Ports().LookupKey(key)`、`Observation(id)`、`Neighbors()` |
| 二层学习 | `Learning: &snmp.LearningQuery{}` | `Learning().LookupMAC(mac)`、`LookupPort(id)`、`Database(fdb)` |
| IP 绑定 | `Bindings: &snmp.BindingQuery{}` | `Bindings().LookupIP(addr)`、`LookupMAC(mac)`、`Sources()` |
| 终端位置 | `Endpoints: &snmp.EndpointQuery{}` | `Endpoints().LookupIP(addr)`、`LookupMAC(mac)`、`LookupPort(id)` 和 `Role(id)` |
| [动态方法](methods.md) | `Methods: []snmp.MethodQuery{q}` | `snapshot.Method(q)` 返回样本和是否选择该查询 |

可以组合多个选择。空查询不会发起 I/O。端口查询和 MAC 学习共享已采集的转发表。接口状态只对本轮已验证的接口集合做关联。结果可在客户端关闭后并发读取。空快照的未选项为 `Unverified`。调用方必须同时处理返回错误和可用数据，按表查看 `Coverage()`。设备在遍历期间可能发生变化。

动态方法与业务查询共享本轮读取预算和完整列缓存。例如将 `q := snmp.MethodQuery{Name: "IF-MIB::ifName", Exact: "2"}` 与端口快照一起采集。用同一个 `q` 取回结果，空结果也需检查 `Completion` 和 `Coverage()`。原生复合索引可使用 `Prefix`。单个查询的 `Exact`、`Prefix` 互斥，重复提交完全相同的查询将返回 `ErrMalformed`。

清单的 `Components` 和 `Wireless` 选项用于额外读取厂商部件和无线资产。`MACOnly` 可省去定位时的 ARP/ND 查询，显式提供 `Bindings` 时仍会采集。普通绑定保留未解析和非以太地址。指定 `BindingQuery.VRF` 时按该实例的成员、有效性和本机地址进行过滤。

### 端口键和实际来源

`Ports().LookupKey(key)` 对名称、描述、别名做原文精确匹配，保留所有匹配端口。先检查 `Completion == snmp.Complete` 和匹配数，再用 `PortMatch.Interface` 取快照。规则可把 `ports.name` 映射到 `ifDescr` 或其他表。迁移自 v0.1.0 时，请用 `PortMatch.Sources` 检查实际符号，用 `Evidence` 获取原始 `SourceIndex` 和 `Derived` 标记。同一单元同时提供名称和描述时只计一次。精确键保留原文中的制表符、换行等字符。`Port` 的展示字段会清理控制字符，不能保证它们可直接用于反查。

## 判断终端位置

1. 每条转发观测保留来源、原始索引、学习状态、桥端口、接口映射和 VLAN 候选。相同 FDB 可服务多个 VLAN。FDB 零值与未知值分别表示。
2. 只将明确学习的非本机单播 MAC 与工作的本机接口关联。桥端口必须有映射。聚合、标记流量、其他邻居、无线关联和矛盾的 VLAN 证据会阻止确认。
3. 成功授权必须在相同接口和会话索引下具有精确的客户端 MAC 以及 `authorizationSuccess(6)`。LLDP 路径要求可靠的本地映射、远端 MAC 类型端口标识完全匹配、启用能力为 stationOnly。名称、数字推断和仅支持该能力都不够。
4. 位置查询返回原始证据、候选的 `Evidence` 与 `Barriers`、全局 `Reasons`，以及独立的 `Confirmed`。只有 `State == snmp.Present` 才能引用确认端口。运行态边缘口只表示端口角色。物理直连和全网唯一性均超出本机观测范围。
5. 以 IP 查询时先检查地址自身的 `Confirmed`。同 IP 多 MAC、不同 Zone 或链路本地地址跨接口时，仍可检查各个 MAC 的候选，不能把某个 MAC 的结论赋给整个 IP。三层接口可能是 SVI。
6. 采集完整与位置确认是两个维度。外部规则替换接入依据时返回 `ReasonUntrustedSource`，设备身份冲突时返回 `ReasonIdentityConflict`。两者都阻止确认，采集覆盖仍按实际读取计算。若同时出现 `ReasonIncomplete`，还应检查缺失或失败的表。缺少证据不能用于删除上层已有的终端记录。

从 v0.1.0 迁移时请检查以下变化。

- 端口状态、授权、邻居及桥表的数值必须与 MIB 声明的线类型相符。若读取器显式返回错误的 BER 类型，例如用 Counter32 表示已授权状态，结果会标记为部分采集，保留可用的同级观测并阻止确认接入。无 BER 标签的旧录制继续由领域解码器校验。
- LLDP 的 `stationOnly` 表示设备只有终端能力。如果 `SysCapEnabled` 指示 `stationOnly`，但已观测的 `SysCapSupported` 显示桥接、转发等其他能力，则保留邻居并在候选中标明 `ReasonConflict`。仅缺失支持位图不影响对启用位图的判断。
- LLDPv2 保留每个代理的邻居。只有完整的 `lldpV2DestMACAddress` 表能将唯一代理对应到 `01:80:c2:00:00:0e` 时，其邻居才提供本机接入证据。用 `n.NearestBridge.State == snmp.Present && n.NearestBridge.Value` 检查。其他代理和无法验证的代理不会独立支持或否定接入。表截断等采集失败仍影响覆盖。
- `Endpoints().LookupPort(id)` 在学习记录之外，还合并该接口的授权会话及可定位的 LLDP 端口 MAC。结果按 MAC 去重并保留跨接口观测。FDB 老化后仍可看到会话或邻居，此时 `ReasonNotLearned` 说明缺少学习记录，不能确认接入。只需转发表时继续使用 `Learning().LookupPort(id)`。

## 作用域和总量限制

`CollectionQuery.Scopes` 只追加调用方明确列出的作用域。采集当前视图后，逐个向提供器请求授权。通过 `snapshot.Scopes()` 迭代隔离的子结果。每个作用域维护独立缓存、接口索引与证据。提供器失败时标记该作用域并丢弃未正常交还的结果。取消后停止借用其他上下文。

`ContextProvider` 的新签名如下。提供器应先按资产与逻辑范围校验权限，再根据协议和 `ContextSpec` 选择读取器，并在回调结束后释放它。

```go
func(ctx context.Context, spec snmp.ContextSpec,
    use func(snmp.ScopeBinding) error) error
```

`ScopeBinding` 含 `Reader`、`Version` 和 `ProtocolContext`。v3 传真实上下文名，v1/v2c 传不含凭据的逻辑标识。命名模板不授予权限。受管连接核对已知协议、作用域及显式资产标识。第三方读取器的身份和真实报文计量由上层负责。

受管传输同时执行本轮父连接的请求、响应字节总量限制和各子读取器的独立限制。回放使用 `WithReplayScopes` 或 `WithReplayBindings`，每份录制数据保留原始时间。多设备调度、存储、历史及授权凭据由宿主维护。

## 命令与 MCP

```sh
go run ./cmd/snmp --help
go run ./cmd/snmp mib inspect IF-MIB::ifName
go run ./cmd/snmp method list
go run ./cmd/snmp method describe ports.name
go run ./cmd/snmp method check IF-MIB::ifName
go run ./cmd/snmp method read Q-BRIDGE-MIB::dot1qTpFdbPort --prefix 7
go run ./cmd/snmp device inventory --device edge-01
go run ./cmd/snmp device collect
go run ./cmd/snmp port observe --port eth1
go run ./cmd/snmp port issues
go run ./cmd/snmp mac list --limit 25
go run ./cmd/snmp binding list --output json
go run ./cmd/snmp node locate --mac 00:11:22:33:44:55
go run ./cmd/snmp change preview --if-index 1 --alias desk-1
go run ./cmd/snmp plan review --file cmd/snmp/testdata/alias.json
go run ./cmd/snmp mcp
```

单设备示例使用合成资产 `edge-01`。普通查询按需物化固定数据，`device.collect` 显式刷新当前会话的快照。预览复用上述唯一输入对应的离线 v4 计划。实际接入时由宿主在鉴权后提供资产、快照标识、采集权限及只读 `Changes().Plan` 能力。宿主隔离预览与执行，批准和执行留在人工流程。

单设备 CLI 默认输出表格，`--output json` 输出 [ResultPage v1](../result-page.schema.json)。标准输出只承载结果，诊断输出到 stderr。编译后的程序退出码为 0 成功、1 失败、2 参数无效、3 部分完成、130 取消。`go run` 自身会转换程序的非零退出码。

`mib inspect` 和 `method describe` 仅查看元数据。`method check` 实际执行一次读取。`method read` 可用 `--index` 选定完整实例，或用 `--prefix` 选择复合索引的前几个分量。CLI 展示设备可解析的业务方法，MCP 仅发布宿主显式允许的查询。示例允许 `ports.name`、`IF-MIB::ifName`、`Q-BRIDGE-MIB::dot1qTpFdbPort` 和 `SNMPv2-MIB::sysName`。其中 `mib.inspect` 只接受后三个限定符号。

MCP 示例采用标准输入输出，每行一条 JSON-RPC 消息。执行 `initialize` 和 `notifications/initialized` 后，`tools/list` 返回 14 个单设备工具和两个[批次结果检索工具](batch.md)，各自附带输入输出 Schema。下面演示一次位置查询。

```json
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"node.locate","arguments":{"device":"edge-01","ip":"192.0.2.10"}}}
```

`plan.review` 接收 `plan` 参数，优先传导出时的原始 JSON 字符串，以保持键序和转义。它不接受本地路径。预览和审阅只返回摘要、动作和目标标识。设备身份、摘要或计划内容都不能替代审批。

### 分页与错误

宿主为每份快照分配与授权范围绑定的唯一标识，并在每次查询时校验访问权。调用 `snapshot.MACReport().Page(snmp.PageRequest{Device: id, Snapshot: revision})`。默认 25 行，最多 100 行，紧凑 JSON 上限 64 KiB。单条记录超过容量时返回 `partial` 与 `row_too_large`，游标仍向前推进。更换资产、快照、操作、作用域或定位条件后，旧游标失效。游标仅用于定位页，不是授权令牌。

结果中的 `completion` 表示数据覆盖，`next` 表示仍有下一页，`state` 表示具体观测或定位判断。计划结果的 `snapshot` 是摘要，`observed_at` 为零时间。计划审阅无法推断实时设备状态。输出不直接序列化内部快照、传输错误、授权会话 ID 或完整变更内容。

批量或单设备查询均可增加 `CollectionQuery.Counters`。样本保存与速率判断见[端口双采样](counters.md)。旧操作保持 v1，新证据字段和冻结诊断使用 [v2 结果页](tools-v2.md)。

## 迁移

- `ForwardingEntry.VLANs` 使用不可变 `VLANSet`。把 `len(row.VLANs)` 调整为 `row.VLANs.Len()`，遍历用 `range row.VLANs.All()`，需要可编辑切片时调用 `Values()`。
- 固定版 MIB 的新增读取项包括学习状态、LLDP 启用能力、认证会话 MAC 及状态、运行态边缘端口、现代与传统 ARP/ND 表。更新录制数据时分别声明完整空表和不支持。没有记录的列保持离线缺失。
- 终端查询会核对入口 PVID 与活动接口堆栈关系。检查 `Coverage()` 的 `ingress` 和 `stack`，并为回放补齐对应列。即使没有出口成员行，也可能读到明确的 PVID。`PortRole.PVIDInferred` 表示由唯一无标签成员推断的 PVID。
- 逻辑聚合接口及其活动成员均不能作为已确认的直连接口。VOSS 的多个 MLT 复用逻辑接口或成员时返回部分结果。VLAN 位图过短时，未覆盖端口的 `Untagged` 为 `Invalid`，不能按带标签处理。
- 策略 4.2 及更早的变更计划须按业务意图重新规划并审批。详见[写入与对账](changes.md)。
