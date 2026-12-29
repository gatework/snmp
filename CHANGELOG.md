# 版本变更

## v0.2.0

- **升级前请停止复用审批**。v4 计划沿用格式，写策略升级到 4.1。所有旧策略计划均须按业务参数重新生成并审批。暂停 `layer3.arista` 的 `SetPortVLAN`，保留 `device.Switching().AccessVLAN(ctx, 42, 100)` [只读核查](docs/changes.md)。其余授权未扩大。
- [协议层](docs/protocol.md)校验 v1 例外、响应基数、遍历顺序和结束标记。非标准的错误回显可能从完整空表变为部分结果。可用 `errors.Is` 区分 `ErrRequestTimeout`、`ErrProtocolRejected` 与宿主截止时间。
- 端口和邻居关联保留真实来源与索引。C1300 双工要求 MAU 运行证据，LLDPv2 本地推断要求最近网桥代理。更新录制时补充状态列及代理索引，参见[关联证据](docs/collection.md)。
- `Ports.Counters` 保留原签名。指定接口只读精确实例，非法高容量响应不会降级为低容量。新增 [`SampleCounters`、`CompareCounters`](docs/counters.md) 和 `CollectionQuery.Counters`。使用具名字段构造查询，宿主决定何时采样、保存和提供上界。
- 保留 v1 JSON 契约。新增 [v2 单设备及批量结果页](docs/tools-v2.md)、来源和失败分类、离线 `port counters` 与 `port rates`。MCP 只查已授权的冻结诊断结果。`Report.Page` 继续输出 v1，新诊断用 `Report.PageV2`。

### 可靠性与性能改进

- 变更规划、导入和读回校验显式 BER 类型。VLAN 表不可见时，`noSuchObject` 无法证明某行缺失。此时创建会被阻止，删除读回保留待对账状态。详见[变更证据](docs/changes.md)。
- 同轮 GETBULK 失败后成功重读的整列可以复用。取消后到达的读数不能确认存在或缺失。端口、FDB、LLDP 和授权状态的显式类型错误，以及 LLDP 终端能力冲突，均会阻止接入确认。
- 报告校验已绑定的设备 ID，游标纳入协议上下文。切换上下文或升级时重新从第一页获取游标。批量 v2 保留原始索引，超大行标注缺口后继续。MCP 交付的行与冻结录制隔离。
- `CounterReport` 和 `RateReport` 按页生成证据。两个样本的端口集合可不同。接口键值冲突、空白端口名以及中断的列均保留已有观测，避免据此得出确定速率。见[基准与回归](docs/verification.md)。

## v0.1.0

首次发布 Go 模块 `github.com/gatework/snmp`，需要 Go 1.27。本节同时记录开发阶段的接口调整，使用过本地原型的调用方需重新编译并校对业务边界。

- 新增 [BatchCollector](docs/batch.md)、批次收据、离线批量命令和 MCP 已授权结果检索。消费回调可以逐设备保存快照。
- `Methods.Bind` 与 `Resolve` 支持已知数字 OID 与实例。`MethodResults` 保留原请求、实际读取来源和回退原因。原生受保护列不再隐式读取其他对象。绑定失败的覆盖状态改为 `Unverified`。
- 新增 `Open(ctx, cfg)` 自动识别单台设备。`Device.Platform()` 和 `InventorySnapshot.Platform()` 保留只读选择与产品信息。原 `Dial` 仍只建立连接。
- 识别只读取三个标准字段。`Match`、`MatchWith` 与 `System.Profile` 使用相同的读取判定。支持仅有产品 OID 的设备，身份矛盾时禁用私有策略和变更。重新识别失败后仅保留标准读取。
- 读取规则支持 `vendor` 和 `model`，`version` 默认使用发现时推导出的固件信息。按领域装配交换、无线、供电和服务实现，资产查询复用设备视图的身份。
- 新增 `LoadLibrary` 和 `WithLibrary`，支持本地原始 MIB 和版本化 JSON 设备规则。内置与运行时目录复用编译器，按声明和导入闭包链接，修正 IEEE CFM 与 SECY 同 OID 的索引串表。
- 新增 `Device.Methods()` 和 `CollectionQuery.Methods`，保留动态字段的原始索引、值和来源。增加五个 MIB 与方法查询操作，MCP 名称由宿主显式授权。
- `PortState.Duplex` 由数字字段改为 `Field[Duplex]`，业务值使用 `HalfDuplex`、`FullDuplex`。需要原始枚举时读取 `ports.duplex` 的 `Raw`。
- 移除 Perl 动态兼容视图、方法清单、别名、显示投影和旧写入入口。设备识别使用 `Profile().Driver` 与 `Rule`。字段保留真实读值，端口展示名交给使用方决定。
- 通过 `client.Device()` 和 `client.Discover(ctx)` 取得稳定视图。端口批量关联用 `Ports().Snapshot`，多次按需读取可使用 `List`、`Get` 或 `Observe`。
- 接口堆栈、介质、STP 防护、MST、聚合、端口授权、供电、无线客户端与硬件部件使用领域类型表达。序列号选择优先使用明确读值，同级按数值 ID 排序。
- VRF 列表和归属完整性使用同一份 `VRFList`。上下文、回退名称、已知排除项和管理地址证据分别通过显式参数提供。
- 内置对象使用 `DefaultCatalog()` 按需解析。移除预建的 `StandardRegistry`，手工 OID 映射仍可用 `NewRegistry`。
- 变更采用 v4 计划及受控执行。已有计划和批准失效，必须重新生成并审批。端口重映射、介质配置漂移和预算不足会阻止后续写入。
- 新增 `Device.Collect`、设备清单与终端证据快照、精确端口键检索及分作用域覆盖。空查询不读取设备。
- `ForwardingEntry.VLANs` 改为只读 `VLANSet`，可使用 `All()`、`Contains()`、`Len()` 或 `Values()`。同步更新回放中的 FDB 状态、LLDP 启用能力、授权会话和地址源列。
- `ContextProvider` 接收 `ContextSpec`，回调传入带有读取器、版本和协议标识的 `ScopeBinding`。旧提供器需要调整签名。
- 变更计划增加映射与分支依据，执行结果分别报告 `Attempted`、`Final` 和 `NeedsReconciliation`。旧版文件不能直接导入。
- 增加机器结果 v1、离线 CLI 和 MCP stdio 示例，操作及迁移见[关联与工具契约](docs/collection.md)。

详见[对象与边界](docs/design.md)和[变更与审批](docs/changes.md)。
