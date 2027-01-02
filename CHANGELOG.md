# 版本变更

## v0.5.0

- **写策略升至 4.3。** 所有旧计划和审批失效，包括策略 4.2 生成的 v4 计划。按原业务意图重新规划和审批，已发出但未确认的写入须先对账。RapidCity 加入、移除带标签成员时核实标签模式及相关 PVID。HP 加入时核实静态无标签位，并在读回时复核。未扩大写入授权。详见[变更迁移](docs/changes.md)。
- [终端定位](docs/collection.md)单独核对入口 PVID、逻辑聚合接口和活动堆栈成员。防止 VOSS 多个 MLT 复用接口时误归属。`PortRole.PVIDInferred` 标记推断的 PVID。出口位图未覆盖的端口不再被当成已证实的带标签成员。
- [VRF 子网](docs/routing.md)新增 `VRFSubnet.Interfaces`。同一优先级有多个接口时，`Interface.State` 为 `Unknown`。明确属于其他 VRF 的接口不能作为本 VRF 的直连接口。请用具名字段构造 `VRFSubnet` 和 `PortRole`。
- [动态方法](docs/methods.md)的认证状态和机箱序列号查询统一校验整表与精确实例，只读所需的 1 列和至多 2 列。来源不受支持、枚举无效或遍历中断时，单项与批量查询均保留错误和已有证据。
- 无线 SSID、射频和关联查询按各自来源的 MIB 校验名称字节长度。标准 `dot11DesiredSSID` 接受 0 至 32 字节。超长值标为无效，保留同表其他有效行。见[验收记录](docs/verification.md)。

## v0.4.0

- **破坏性变更**　`ForwardingEntry.Port` 改为 `Field[BridgePort]`。新增 `RawPort`、`Aggregate` 和 `DesignatedMember`，区分原始编号、桥端口、聚合接口及指定成员。请先读[迁移说明](docs/migration-v0.4.md)。
- 新增 `Capabilities.Reads`、`Switching.PVID`、`Wireless.SSIDs` 和邻居管理地址选择方法，含[离线示例](example_domains_test.go)。VLAN 索引支持完整的无符号本地范围，拒绝 0 和 4095。
- 动态读取校验枚举，记录组合方法实际读取的对象、范围和回退原因。实体和认证精确查询限制到所需实例。环境观测保留列中断与单元缺失的区别。
- 对照 SNMP::Info 3.986002 改进设备识别、交换映射、无线资产、邻居关联和 Fortinet IPv4 归属。缺少可信 MIB 的 10 个私有对象[单独列明](docs/migration-v0.4.md#缺少定义的对象)。
- RapidCity 规划时确认目标已满足会返回 `ErrAlreadySatisfied`，可用 `errors.Is` 匹配 `ErrChangeConflict`。沿用计划格式 v4 和写策略 4.2。见[验收记录](docs/verification.md)。

## v0.3.0

- `Ports.Get(ctx, id)` 保留签名，先验证目标 `ifIndex`，再按设备规则读取该端口。标准视图通常执行 5 次 GET，速率饱和时加读 `ifHighSpeed`。10,000 个接口的合成基准中，单次分配量从约 47.5 MB 降至 15.2 KB。见[验收记录](docs/verification.md)。
- 新增 [`Routing.BGPPeers`](docs/routing.md)，支持标准 BGP4 IPv4 和 Cisco 双栈邻居。Cisco 状态列明确不支持或完整为空时可回退标准表。会话状态、管理状态、远端 AS、标识符、计时与最后错误分别保留。
- 新增 `Routing.OSPFNeighbors` 和 `Routing.OSPFv3Neighbors`，共用 `OSPFState`。按完整索引保留无编号接口和链路本地邻居。三个路由查询均通过根包提供，含[离线示例](docs/routing.md)。

### 升级提示

- 自定义 `Reader` 需在 `Read` 中提供端口实例。单个实例缺失不会触发空表回退。按 `indexBy` 关联的规则仍需读取相关列。仅有全表遍历实现时可继续使用 `List` 或 `Snapshot`。见[读取语义](docs/design.md)。
- 从 v0.2.0 升级沿用写策略 4.2，未增加写入权限。更早的计划须重新生成并审批。Arista 接入 VLAN 写入仍停用，详见[变更说明](docs/changes.md)。

## v0.2.0

- **升级前请停止复用审批**。v4 计划沿用格式，写策略升级到 4.2。所有旧策略计划均须按业务参数重新生成并审批。暂停 `layer3.arista` 的 `SetPortVLAN`，保留 `device.Switching().AccessVLAN(ctx, 42, 100)` [只读核查](docs/changes.md)。其余授权未扩大。
- [协议层](docs/protocol.md)校验 v1 例外、响应基数、遍历顺序和结束标记。非标准的错误回显可能从完整空表变为部分结果。可用 `errors.Is` 区分 `ErrRequestTimeout`、`ErrProtocolRejected` 与宿主截止时间。
- 端口和邻居关联保留真实来源与索引。C1300 双工要求 MAU 运行证据，LLDPv2 本地推断要求最近网桥代理。更新录制时补充状态列及代理索引，参见[关联证据](docs/collection.md)。
- `Ports.Counters` 保留原签名。指定接口只读精确实例，非法高容量响应不会降级为低容量。新增 [`SampleCounters`、`CompareCounters`](docs/counters.md) 和 `CollectionQuery.Counters`。使用具名字段构造查询，宿主决定何时采样、保存和提供上界。
- 保留 v1 JSON 契约。新增 [v2 单设备及批量结果页](docs/tools-v2.md)、来源和失败分类、离线 `port counters` 与 `port rates`。MCP 只查已授权的冻结诊断结果。`Report.Page` 继续输出 v1，新诊断用 `Report.PageV2`。

### 采集与变更迁移

- 发现后的变更绑定发现时的原生 `sysObjectID`。缺少型号标识的发现视图只读，型号变化后请重新发现、核实资产并重新审批。HP 桥口切换接入 VLAN 要求允许无标签入站，并验证目标出口与无标签两张位图。写前按映射表分页预留最低读回请求数。
- 使用目录的 `Get` 和 `ReadColumn` 校验显式 BER 标签。`noSuchObject` 返回 `ErrNoSuchObject`，不再当作实例缺失。资产查询遇到不支持与超时等混合错误会保留失败原因。含有效资产字段或关联行的中断批次按部分成功交付。
- `LookupKey` 使用未清理的文本。显示值可能经过控制字符处理，调用方应保存原始键或使用已确认的 ifIndex。
- Cisco VRF 成员冲突或指向未知实例时不再推断默认归属。标准直连路由严格校验网络前缀、策略 OID 和下一跳。IS-IS 录制需补充 `ISIS-MIB::isisISAdjIPAddrType`。IS-IS 和 EIGRP 地址必须与同索引地址族匹配，证据不全时保留有效行并返回部分结果。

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
