# 版本变更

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
