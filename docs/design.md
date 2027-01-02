# 设备对象与采集模型

## 生命周期

客户端拥有一次会话的生命周期，设备对象固定一次能力选择及 MIB 目录。业务对象是持有同一设备视图的轻量值。调用者可以长期保存 `device.Ports()`，每次查询都会重新采集。需要复用同一轮数据时保存返回的快照。

1. `New` 借用读取器，`Wrap` 借用 GoSNMP 会话，`Dial` 管理连接。三者均从标准视图开始。`Open` 在返回前完成连接和发现，失败会释放连接。
2. `Discover` 读取系统标识，结合可选的 `Evidence` 确定读取驱动，随后按 `WithLibrary` 的规则组合只读能力。客户端以原子指针发布视图。已借出的视图继续使用原驱动，再次识别失败后当前视图只允许标准读取。
3. `Identity()` 保留识别事实，`Profile().Driver` 和 `Profile().Rule` 说明读取驱动如何选出。`Platform()` 在同一份发现结果中提供厂商、OS、机型和版本，`InventorySnapshot.Platform()` 保留采集时的选择。`Providers()` 列出只读规则指定的领域实现。`Capabilities()` 返回当前视图的查询策略副本。远端可能没有实现某列，也可能限制当前用户读取该列。
4. `Close` 使相关视图失效，并等待在途 I/O。不要在执行中的 Walk 回调内关闭同一客户端。自定义 Reader 的并发能力由提供方保证。

## 从地址选择设备实现

1. `Open` 对单一配置目标建立会话。识别在同一预算中依次读取 `sysObjectID`、`sysDescr`、`sysServices`。显式缺失可由剩余证据补足，三项均无有效信息时返回 `ErrMissing`。超时、解码异常、预算耗尽和回放未覆盖均会终止本次识别。
2. [识别器](../internal/identify/read.go)结合企业号、产品后缀、服务位、型号描述和 OEM 规则选出读取驱动。已知产品可用[固定目录的唯一注册名](../internal/identify/product.go)进一步区分同一企业号下的系列。例如 Cisco 的 `9.1.366` 和 `9.1.3239` 分别对应 C3550 和 C1300，在缺少描述时仍能分开处理。若强证据冲突，`Platform().Rule` 为 `conflict`，保留原始身份供诊断，停用私有实现与外部规则。
3. [清单策略](../internal/inventory/strategy.go)从本地目录和描述提取产品字段。[规则绑定](../internal/profile/match.go)使用这些字段选择方法和领域实现。规则输出不会重新参与设备识别。`Platform()` 的版本只代表发现时的信息，私有表读出的详细版本见 `Inventory()`。
4. [驱动装配](../internal/driver/strategy.go)把数据源、读取方法和索引解码逻辑组合到同一个设备视图。交换、供电、无线、邻居和业务绑定可分别选用不同实现。借用授权上下文时沿用已有选择，并使用该上下文自己的读取器。VLAN、MST、FDB 和 STP 跟随交换实现，VRF 跟随路由实现。
5. 实际查询只执行选定业务。例如 FortiGate、FortiManager、FortiAnalyzer、FortiSwitch 和 FortiAuthenticator 共享 Fortinet 企业号，版本读取按[产品线](../internal/inventory/vendor.go)选择私有标量。某系列缺失版本值时不会拿另一个系列的版本替代。识别后如设备或固件发生变化，调用 `Discover` 更新视图。

## 同一业务如何适配不同设备

以 [SNMP::Info 3.986000](https://github.com/netdisco/snmp-info/tree/fea81ed11bb560014a4ab51021cae4b4e92396c8) 为基线，已按 [3.986002](https://github.com/netdisco/snmp-info/tree/0633523e395cc8e577b96c334be5e79f492f3458) 核对[领域差异与缺口](migration-v0.4.md)。设备识别、方法定义和一次读取分别有各自的生命周期。

| 设计问题 | 上游算法 | Go 中的约束 |
| --- | --- | --- |
| 哪些实现适用于这台设备 | [device_type](https://github.com/netdisco/snmp-info/blob/fea81ed11bb560014a4ab51021cae4b4e92396c8/lib/SNMP/Info.pm#L2686) 组合系统标识、描述与服务层信息 | `Discover` 固定识别依据，再按领域绑定只读实现。外部规则不参与写入身份判定 |
| 调用名指向哪个对象 | [can 与 AUTOLOAD](https://github.com/netdisco/snmp-info/blob/fea81ed11bb560014a4ab51021cae4b4e92396c8/lib/SNMP/Info.pm#L7261-L7370) 优先解析已有方法，随后验证动态字段并区分标量、表列 | `Resolve` 将业务名或 MIB 符号绑定到当前视图。进程可以共享编译后的目录，但不能按方法名全局复用已绑定的设备方法 |
| 不同表如何表达相同业务 | [GLOBALS、FUNCS 与 MUNGE](https://github.com/netdisco/snmp-info/blob/fea81ed11bb560014a4ab51021cae4b4e92396c8/lib/SNMP/Info.pm#L4674-L4838) 分别描述标量、表列及转换 | [读取规则](methods.md) 声明候选、索引关联与值转换。复杂计算复用具名 Go 算法，结果分开保存业务值和原始观测 |

以运行态双工为例，[C3550](https://github.com/netdisco/snmp-info/blob/fea81ed11bb560014a4ab51021cae4b4e92396c8/lib/SNMP/Info/Layer3/C3550.pm#L111-L134) 优先查 EtherLike，旧型号可走 [CiscoStack 的端口映射](https://github.com/netdisco/snmp-info/blob/fea81ed11bb560014a4ab51021cae4b4e92396c8/lib/SNMP/Info/CiscoStack.pm#L147-L175)。[双工回归测试](../methods_test.go)用同一个原始整数 2 验证两条路径。前者按接口索引读出半双工，后者将模块端口键 `2.7` 映射到接口 1，得到全双工。完整空表允许按[内置规则](../internal/driver/methods.json)回退，中途失败和单行缺失保留原有证据。Go 实现不根据配置能力位推断运行态，C1300 的候选取自当前 `ifMauType`，管理配置与运行状态分别处理。

## 组合查询

`Device.Collect` 合并本轮所选领域的读取需求。每个结果保留采集范围和来源。终端判定由独立的 `internal/endpoint` 包处理，它只读取领域观测。参数选择、证据门槛和调用端迁移见[单设备关联与工具契约](collection.md)。

[BatchCollector](batch.md) 在单个设备视图之外组织一次性采集。借鉴 Netdisco 的 [WalkJobs](https://github.com/netdisco/netdisco/blob/29324b9b89be895d12cb2614143fc14c4b61ae88/lib/App/Netdisco/DB/Result/Virtual/WalkJobs.pm#L12-L41) 和 [DiscoverAll](https://github.com/netdisco/netdisco/blob/29324b9b89be895d12cb2614143fc14c4b61ae88/lib/App/Netdisco/Worker/Plugin/DiscoverAll.pm#L21-L42)，由宿主决定授权清单、调度和保留策略。库对每台设备保存独立预算，识别之后重新绑定读取策略。批次分开报告采集与交付状态。

## 业务对象

| 从 Device 取得 | 典型查询 | 关联依据与限制 |
| --- | --- | --- |
| `System`、`Inventory`、`BaseMAC` | 系统标识、软硬件版本、主序列号、基础地址 | ENTITY 的明确序列号优先于描述推断，同级按数字组件 ID 选取。Juniper 虚拟机箱仅在可确认唯一主控时用其信息补缺 |
| `Ports()` | `Get`、`List`、`Snapshot`、`Media`、`Stack`、`Counters` | ifIndex 在设备与作用域内有效。多介质以接口和 MAU 序号联合标识，接口堆栈保留上下层关系 |
| `Ports()` | `Power`、`PowerBudgets`、`Authentication`、`Security`、`AuthorizationSessions`、`ErrorDisabled` | PSE 组与端口号独立于 ifIndex。组预算不可重复计入每个端口。认证会话保留源索引 |
| `Switching()` | `VLANs`、`PVID`、`Memberships`、`Forwarding`、`Database`、`LinkGroups` | 桥端口通过映射表关联接口。一个 FDB 可关联多个 VLAN。FDB 0 需有观测依据，VLANIndex 与写入用 VLANID 分离 |
| `Switching()` | `SpanningTrees`、`Protection`、`MSTRegions`、`MSTAssignments` | 保留树实例、端口以及保护配置的来源和有效范围 |
| `Topology()` | `Neighbors` | 驱动选择 LLDP、CDP、AMAP、EDP、FDP、SONMP 或 MNDP。跨协议保留独立观测，纯数字猜测的端口不参与快照关联 |
| `Routing()` | `Addresses`、`Bindings`、`Routes`、`VRFs`、`VRF`、`RootAddress`、`ISISPeers`、`EIGRPPeers` | IPv4、IPv6 使用 netip。VRF 归属取决于成员覆盖。管理地址的额外确认信息由参数显式传入 |
| `Routing()` | [`BGPPeers`、`OSPFNeighbors`、`OSPFv3Neighbors`](routing.md) | 以状态列确定邻居集合，保留完整索引。Cisco 双栈 BGP 与标准 BGP4 分表读取 |
| `Wireless()` | `AccessPoints`、`Radios`、`SSIDs`、`Associations`、`Addresses`、`ClientStatistics`、`Links` | 同一终端可有多个关联。SSID 保留字节，统计量保留计数方向、来源和速率单位 |
| `Chassis()` | `Get`、`Entities`、`Components`、`Resources`、`Environment`、`Health` | ENTITY 行使用物理索引。F5OS 部件、电源和磁盘及 Foundry 模块以原始来源和索引标识，不虚构 ENTITY 编号或父子关系 |
| `Access()`、`Services()` | `ADSLChannels`、`DOCSISHeadend`、`CableModem`、`Bindings` | 各技术有独立的索引和驱动选择条件 |
| `Methods()` | `Names`、`Resolve`、`Describe`、`Check`、`Read`、`At`、`Prefix` | 按业务名、模块限定名或唯一短名解析。见[接入指南](methods.md) |
| `Changes()` | `Plan`、`Execute`、`Verify` | 只接受已审查的变更类型。详见[变更模型](changes.md) |

## 一次采集

`internal/collect` 为一次查询固定读取器、遍历方式、预算和采集时间。标量缓存仅保存成功读取。组合查询按需共享有容量限制的列缓存，只有完整列可复用。一次 GETBULK 遍历失败时，满足条件的受管连接可以在同一预算中从头尝试 GETNEXT。两次遍历不会拼接成一份完整表。写入前后检查使用独立读值，不能命中旧缓存。

`Ports.Get(ctx, id)` 要求 1 到 2,147,483,647 的 ifIndex。实例明确缺失时返回 `Complete` 和 `ErrMissing`，主对象不支持时返回 `Unsupported`。标准读取返回的索引值与请求不符时停止并报告 `Partial` 和 `ErrMalformed`。身份确认后，个别字段失败仍返回可用数据。名称与别名遵循设备视图规则，单个实例缺失不会触发空表回退，`indexBy` 可读取关联所需的列。速率用 `BPS` 表示，`ifSpeed` 饱和却取不到有效的 `ifHighSpeed` 时不能确认速率。

SONiC 的部分代理在 `ifIndex` 单元返回偏移值。该端口实现用通过校验的 `ifDescr` 实例后缀确定接口编号。单端口、列表、状态和计数器共用同一判据。原生 MIB 读取和写入身份不受影响。

`PortQuery{}` 只读取接口。启用 `State`、`Media`、`Stack`、`Groups`、`VLANs`、`Neighbors` 或 `Forwarding` 后，快照为相关行构建按 ifIndex 查询的索引。接口按数字顺序迭代，组成员关系用行位置保存。关联切片及其内部字节在返回边界复制，VLAN 候选集合通过只读方法共享。没有选择的关系保持 `Unverified`。同轮 SNMP 读取也有时间跨度，设备可能在两张表之间发生变化。

`Sample.Completion` 描述本次请求的覆盖情况，`Field.State` 描述单个值。传输中断、无效行和缺失的回放数据会带上错误。合法且递增的 OID 后缀若不符合列的 INDEX，保留后续有效行并报告部分结果。遇到逆序或重复索引则停止遍历。对于部分设备省略长度的路由、邻居地址和 VRF 表，驱动按该表的业务索引单独解码。缺失的值不能解释为零或默认成员。

## 授权作用域与路由实例

`Scope{Kind, Name}` 描述逻辑位置。`ProtocolContext()` 描述当前会话的协议标识。初始视图的逻辑作用域是零值。VRFKey 同时保留二者和实例名，跨设备存储时还需由调用方加上设备 ID。

- `ContextKinds` 和 `Context` 用当前会话查询命名规则。新作用域的读取器由 `WithContextProvider` 提供。提供方逐次授权并同步调用回调一次，回调返回后临时设备失效。禁止嵌套借用。回放只接受 `WithReplayScopes` 或 `WithReplayBindings` 提供的录制数据。
- `Routing().VRFs(ctx, VRFQuery{})` 在同一观察中返回列表和 `Authoritative`。名称来自调用方回退、只知道管理上下文或成员表不可用时，不能据此确认所有接口归属。
- `VRF("default").WithExclusions(...)` 复制调用方已确认的非默认成员。成员表不受支持时，必须覆盖每个缺少成员证据的实例。未知实例、冲突、错误作用域和部分采集均不能用来推断默认归属。Cisco 回退表中的活动成员必须指向已知实例，多个 VRF 争用同一接口时不能按读取顺序决定归属。

## 目录与扩展

`internal/mib` 内嵌固定的对象定义和清单。构建期生成与运行时加载共用 `internal/mibcompile`，按每个声明模块的导入闭包独立链接。数字 OID 反查可得到多个定义，索引解码使用模块限定名。`internal/schema` 按限定符号解析标量实例或列根。`internal/indexcodec` 根据 INDEX、AUGMENTS、IMPLIED 和长度约束处理复合键。`internal/catalog` 限定驱动可选的私有数据源。调用方可用 `WithCatalog` 注入已编译的目录，也可用 `WithLibrary` 注入带有设备规则的目录。默认目录和写策略保持隔离。

已有的 Aerohive 基础 MAC、FortiAP 资产与无线表、Maipu 环境表和 QNAP 资产表共 19 个可选数值来源缺少内置的可读定义。需要可验证的扩展目录才能使用相应私有数据。合成目录仅用于测试解析和隔离。成功识别型号不会改变这一限制。另有 [3.986002 涉及的 10 个私有对象](migration-v0.4.md#缺少定义的对象)尚未接入。

## 代码分工

根包负责生命周期、授权和对象间组合。`internal/model` 保存通用值。`protocol` 适配 GoSNMP，`replay` 读取录制数据，`query` 校验并执行原生读取。`identify` 识别设备，`profile` 验证规则和绑定只读方法，`driver` 协调厂商表和跨表采集。端口、交换、邻居、路由、无线、机箱及接入业务分别收敛到对应领域包。变更策略在 `internal/change` 单独审查。依赖方向由 [architecture.yaml](../architecture.yaml) 检查。

## 运维能力与验收边界

| 场景 | 所属对象 | 能据此作出的判断 | 会阻止确定结论的条件 |
| --- | --- | --- | --- |
| 单台设备、授权清单 | `Client`、`BatchCollector` | 身份、逐台覆盖、交付状态 | 设备与资产不匹配或授权失败。纯限定 OID 可独立读取 |
| 厂商字段和领域模型 | `Device.Methods`、`Ports` 等 | 记录所选表、原生索引和派生输入 | 索引映射冲突或前置表不完整 |
| 终端位置 | `CollectionSnapshot`、`EndpointSnapshot` | 学习位置、候选、端口角色、可信接入 | 缺乏与学习一致的授权或精确邻居证据，源不可信，存在拓扑冲突 |
| 流量与异常 | `Ports.SampleCounters`、`CompareCounters` | 每个指标的差值、平均速率或无法判断的原因 | 端口身份、采集连续性、对应上界不足 |
| 写入 | `Device.Changes` | 入口意图、所需步骤、最终读回、待对账状态 | 策略、身份、映射、批准、前置条件或预算不满足 |
| 对外结果 | `Report`、`MethodResult` | 已授权快照的 v1 页面或 v2 证据页 | 游标与快照不符、单行超限、请求未授权 |

读路径由设备视图固定选源。采集操作负责预算、上下文与缓存。领域代码消费有状态的值，结果页只投影已有证据。[计数采集器](../internal/driver/counters.go)把同一轮的首组读数提供给后续查询，末次连续性检查使用独立缓存并共享预算。[比较器](../internal/ports/rates.go)只依赖两个窗口和宿主给定的上界。宿主可以在另一进程恢复样本，无需打开连接。

### 接入 VLAN 授权矩阵

按 `SetPortVLAN` 的实际解析分支列出审查依据。各行只适用于[原生授权表](../internal/change/grants.go)中明确列出的驱动。成功读回只涵盖计划内的状态，无法证明端到端流量已恢复。

| 分支 | 目标映射和读回边界 | 用例 |
| --- | --- | --- |
| Cisco VTP | `ifIndex`、唯一活动 VLAN 和 `vmVlan`。中继口原生 VLAN 另有操作 | [TestVTP](../internal/change/policies_test.go) |
| HP 桥口 | 唯一桥端口、允许无标签帧、PVID、目标出口与无标签位。移除旧成员前再次核查目标成员关系 | [TestHPAccess](../internal/change/vlan_test.go) |
| HP4000 | 设备 VLAN 编号与接口联合键，成员标签状态和旧成员过渡 | [TestPhaseBoundaries](../internal/change/resolution_test.go) |
| Extreme | 封装接口按标签与堆栈关系定位。桥口分支另验 PVID、出口和无标签位 | [TestMandatoryBridgeEffects](../internal/change/resolution_test.go) |
| Foundry | 接口对应的成员行状态和标签模式 | [TestFoundry](../internal/change/vlan_test.go) |
| RapidCity | 端口成员位、标签模式和 PVID。删除旧成员前复核旧 PVID | [TestRapidRechecksPVIDBeforeOldMembershipRemoval](../internal/change/resolution_test.go) |
| Arista | 仅提供[分项只读核查](changes.md)，不允许规划接入 VLAN | [TestAristaAccessRequiresMoreThanPVID](../internal/change/policy_revision_test.go) |

### 增加一种设备实现

1. 用固定来源的 MIB 验证符号、访问属性、类型、索引及枚举。先明确输入是业务名、原生列还是实例。精确读取不得扩大范围。
2. 用机型、版本和冲突样本约束驱动匹配。声明式规则可以选择只读来源。多表推断放入领域算法，同时记录参与判断的原始索引，保留未知和无效的区别。
3. 对照完整、确认缺失、不支持、异常中断、重复映射和授权受限场景。比较精确读取、整列、同轮共享和跨上下文行为。通过[协议](protocol.md)和[关联](collection.md)回归后再启用推断。
4. 把读取选择和写入授权分别评审。写路径需规定目标映射、每步前置条件、最终必需效果、意外中断和独立对账，更新策略指纹及审批迁移说明。
5. 验证 Go 对象、CLI、MCP 和版本化页面的一致性。冻结结果先裁定资产及字段权限，再做筛选与分页。发布前重跑[本地验收](verification.md)并另行核实硬件与固件范围。
