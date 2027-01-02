# 离线验收

本地 MIB 验证环境为 darwin/arm64、Go 1.27.5。主模块关闭工作区覆盖，使用固定依赖。验证只使用合成数据、脱敏样本、本机环回代理及本地 MIB 文件。未连接真实设备，也未在设备上执行 SET。

## 验收命令

- `make check MIB_INPUTS=目录` 用于检查规范、依赖、lint、架构、普通与竞态测试、govulncheck、生成器、离线构建、跨包覆盖及短时模糊测试。离线脚本覆盖 linux/amd64、linux/arm64、darwin/arm64 的编译。
- `make verify-mib-sources` 要求固定输入，缺失时失败。常规检查未传入 `MIB_INPUTS` 时明确报告未核验来源。CI 的同名独立任务负责对照原始文件。此次本地重建一致，共 524 个模块、148,466 个对象和 748 条[问题记录](mib-issues.csv)。[编译诊断](mib-diagnostics.csv)按模块分组。
- `make coverage` 使用 `-coverpkg=./...` 汇总跨包调用。主模块语句覆盖率在 v0.2.0、v0.3.0 和 v0.4.0 分别为 86.0%、86.2% 和 86.4%。单个测试包的数字只代表该包测试触发的代码。
- `make fuzz` 以两个 worker 运行下表的 8 个目标。默认每个目标 3 秒，仅覆盖部分输入空间。

| 包 | 模糊测试 |
| --- | --- |
| 根包 | FuzzIndexRoundTrip、FuzzCounterSnapshot |
| internal/model | FuzzValidIndex |
| internal/indexcodec | FuzzDecode |
| internal/capability | FuzzIndexes |
| internal/switching | FuzzFDBIdentity |
| internal/driver | FuzzOID、FuzzParsePlan |

## 目录校验

`make verify-mib-sources MIB_INPUTS=目录` 还会使用运行时加载器直接读取 Netdisco 4.065。已核对未内置的 `ARISTA-IF-MIB::aristaIfErrDisabledReason` 的 OID、显示提示和外部 `ifIndex`。另两项观测共用 `1.0.8802.1.1.3.1.1.1.1.4`，其中 `IEEE802171-CFM-MIB::dot1agCfmStackMacAddress` 具有四段索引，`IEEE8021-SECY-MIB::secyIfTxMaxKeys` 只有一段。测试将运行时结果与内嵌目录逐项比较，并用合成模块覆盖单独、联合与反序加载。

`MIB_INPUTS=目录 go test -count=1 -run TestNetdiscoRuntimeLibrary .` 已用[示例规则](arista-read.json)和合成 Arista 设备验证 `ports.disabled_reason`。索引为 `ifIndex`，端口 1 返回合成值 `link-flap`。该用例核验了本地模块从加载到业务读取的链路。

## 重点回归

| 约束 | 可复核的测试 |
| --- | --- |
| 例外回显、遍历尾部、复合错误和空 IMPLIED 限额 | [termination_test.go](../internal/protocol/termination_test.go)、[implied_limit_test.go](../internal/query/implied_limit_test.go) |
| MAU 唯一性、代理归属、端口反查和来源信任 | [association_evidence_test.go](../association_evidence_test.go)、[methods_test.go](../methods_test.go) |
| 旧批准拒绝、入口与出口分项核查 | [policy_revision_test.go](../internal/change/policy_revision_test.go)、[access_vlan_test.go](../access_vlan_test.go) |
| 端口采集预算、持久化、批量隔离、唯一回绕和时钟 | [counters_test.go](../counters_test.go)、[rates_test.go](../internal/ports/rates_test.go) |
| 证据页、筛选、v1 隔离和已授权冻结计数 | [results_v2_test.go](../results_v2_test.go)、[离线工具](../cmd/snmp/results_v2_test.go)、[录制校验](../cmd/snmp/counters_test.go) |
| 共享重读成功列、保留取消原因和已读取行 | [observation_test.go](../internal/query/observation_test.go) |
| 接入判据的 BER 线型、LLDP 能力冲突、MAU 缺少类型 | [association_wire_test.go](../association_wire_test.go) |
| 变更映射、只读前提、对象不可见和独立读回 | [evidence_test.go](../internal/change/evidence_test.go)、[verify_test.go](../internal/change/verify_test.go) |
| 中断后的存储与恢复、分页边界、空白端口名、宿主上界隔离 | [counter_snapshot_test.go](../counter_snapshot_test.go)、[counter_report_test.go](../counter_report_test.go) |
| 按设备完成顺序交付、按输入顺序对账、并发边界、超时与消费失败 | [batch_test.go](../batch_test.go) |
| 数字 OID、限定符号、歧义、精确实例和前缀范围 | [method_binding_test.go](../method_binding_test.go) |
| 混合请求缺失身份、回退原因、相同对象不同索引及读取中断 | [method_result_test.go](../method_result_test.go) |
| 离线批量命令、派生值、完成数与有值数、跨页筛选约束、MCP 结果授权 | [cmd/snmp/batch_test.go](../cmd/snmp/batch_test.go) |
| 单目标连接、3 个识别字段、9 个环回选源场景及预算耗尽、取消、缺失 | [vendor_open_test.go](../vendor_open_test.go) |
| 产品目录识别、层级缺失、OEM、系列冲突、245 个身份样本 | [read_test.go](../internal/identify/read_test.go) |
| 发现视图、厂商及型号规则、交换上下文、跨视图隔离、失败后的变更保护 | [platform_test.go](../platform_test.go) |
| 厂商资产归一、Fortinet 系列版本选源 | [strategy_test.go](../internal/inventory/strategy_test.go) |
| 原始 MIB、同名选源、索引隔离与模块清单 | [load_test.go](../internal/mibcompile/load_test.go)、[modules_test.go](../internal/schema/modules_test.go) |
| 模板冲突、映射与回退、原生前缀、空 IMPLIED | [profile_test.go](../internal/profile/profile_test.go)、[dynamic_test.go](../internal/query/dynamic_test.go) |
| 新模块、双工选源、视图隔离与接入证据 | [methods_test.go](../methods_test.go) |
| 方法筛选、索引及 MCP 发布范围 | [methods_test.go](../cmd/snmp/methods_test.go) |
| 同轮去重、断开连接后查询、跨作用域隔离、同 IP 多个位置 | [collection_test.go](../collection_test.go) |
| 结果白名单、超长记录、并发快照、游标约束 | [results_test.go](../results_test.go) |
| 离线操作、MCP 参数约束、刷新与分页 | [cli_test.go](../cmd/snmp/cli_test.go)、[mcp_test.go](../cmd/snmp/mcp_test.go) |
| v4 必需效果、目标复核、RapidCity 删除前检查与独立对账 | [resolution_test.go](../internal/change/resolution_test.go) |
| 当前视图与旧视图隔离，关闭后撤销借用 | [device_test.go](../device_test.go)、[scope_test.go](../scope_test.go) |
| 预算与缓存生命周期、借用读连接 | [operation_test.go](../internal/collect/operation_test.go)、[session_test.go](../internal/driver/session_test.go) |
| 跨读取器请求与字节限制、作用域归属、混合错误 | [session_test.go](../internal/driver/session_test.go)、[scope_test.go](../scope_test.go)、[projection_test.go](../internal/driver/projection_test.go) |
| 多来源 ARP/ND、Zone、FDB 学习状态、终端证据 | [bindings_test.go](../internal/driver/bindings_test.go)、[bridge_test.go](../internal/driver/bridge_test.go)、[evidence_test.go](../internal/endpoint/evidence_test.go) |
| 245 个身份样本、端口速率、复合索引与缺失状态 | [observations_test.go](../internal/driver/observations_test.go)、[index_test.go](../internal/query/index_test.go) |
| 端口关系、STP 防护、MST、FDB 0 与未知 | [ports_test.go](../ports_test.go)、[switching_test.go](../switching_test.go)、[领域测试](../internal/switching/switching_test.go) |
| VRF 成员不全、归属冲突、上下文隔离 | [vrf_test.go](../internal/driver/vrf_test.go)、[routing_test.go](../routing_test.go) |
| 设备部件实体键、主控与私有目录 | [components_test.go](../internal/driver/components_test.go)、[optional_inventory_test.go](../internal/driver/optional_inventory_test.go) |
| 多 AP 上联、二进制 SSID、无线统计 | [wireless_test.go](../wireless_test.go)、[optional_wireless_test.go](../internal/driver/optional_wireless_test.go) |
| 计划导入、映射复查、介质前后置条件和失败核验 | [changes_view_test.go](../changes_view_test.go)、[change_target_test.go](../internal/driver/change_target_test.go)、[target_test.go](../internal/change/target_test.go) |

## 采集基准

在 Apple M5 上使用 `-benchmem -benchtime=300ms -count=1` 记录一次本地基线。[BenchmarkReadLeaf](../internal/query/dynamic_test.go) 的三种读取使用同一份 FDB 回放，测试同时核对结果行数。

| 读取范围 | 行数 | 每次耗时 | 每次分配字节 |
| --- | ---: | ---: | ---: |
| 整列 | 1,024 | 345 µs | 395,471 |
| 一个 FDB 前缀 | 32 | 14.0 µs | 15,570 |
| 精确实例 | 1 | 1.63 µs | 2,864 |

同样的基准参数下，[BenchmarkBatchCollect](../batch_test.go) 对 64 台合成设备各读取一次 `sysName` 并交付结果，每批约 476 µs、688,931 字节、5,570 次分配。[BenchmarkMethodJoin](../method_result_test.go) 将 768 条 Cisco Stack 端口记录关联到接口索引并核对来源，每轮约 1.69 ms、1,434,730 字节。

`BenchmarkPortSnapshot` 采集 48 和 2,048 个接口时均调用 21 次 `Reader.Walk`，快照内按接口查找均为零分配。早期版本的 `BenchmarkSharedFDB` 中 5 万条 MAC 在 1 个及 4,094 个 VLAN 共享 FDB 时，每次分别分配约 13.4 MB 和 14.2 MB。运行方式见[工程检查](../tools/README.md)。合成读取器的遍历次数和耗时不能外推生产网络的报文数量与延迟。

[BenchmarkSampleCounters](../counters_test.go) 对每个接口采一次带前后检查的 13 项计数，回放提供完整高容量列。下表是一次本机结果，`gets` 与 `walks` 均指 SDK 调用 `Reader` 的次数。低容量回退和重试会增加工作量。

| 接口数 | 每次耗时 | 字节/次 | 分配次数 | gets | walks |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 个精确实例 | 39.4 µs | 65,296 | 458 | 20 | 0 |
| 48 个全表 | 246 µs | 299,121 | 924 | 2 | 18 |
| 2,048 个全表 | 9.74 ms | 16,590,816 | 73,790 | 2 | 18 |

### 计数器报告首屏

[BenchmarkCounterReport](../counter_report_bench_test.go) 在 Apple M5、darwin/arm64、Go 1.27.5 上串行运行，`-cpu=1 -benchtime=150ms -count=10 -benchmem`。包含创建报告和取得首屏 25 行，采集工作放在计时区间之外。基线为本轮调整前逐条构造完整结果的实现。下表为 `benchstat` 中位数，每组差异均达到统计显著水平（p < 0.001）。内存指标是每次操作累计分配量。

| 接口数与报告 | 原耗时 | 当前耗时 | 原分配量 | 当前分配量 |
| --- | ---: | ---: | ---: | ---: |
| 48 口原始计数 | 323 µs | 50.2 µs | 1,341 KiB | 86.2 KiB |
| 48 口速率 | 463 µs | 79.4 µs | 1,272 KiB | 108 KiB |
| 2,048 口原始计数 | 18.3 ms | 50.0 µs | 76,558 KiB | 86.2 KiB |
| 2,048 口速率 | 17.3 ms | 199 µs | 50,343 KiB | 375 KiB |

该基准反映首屏延迟。翻完所有页面仍要逐个计算相应指标。需要整个差值集合的宿主可直接调用 `CompareCounters`。

## 命令与工具

独立验证使用 `github.com/santhosh-tekuri/jsonschema/v6` v6.0.3，按 Draft 2020-12 启用格式断言。14 个[单设备离线操作](collection.md)的实际 JSON 输出符合 [ResultPage v1](../result-page.schema.json)。另有 11 个批量 CLI 页面和 2 个 MCP 结果页面通过 [Batch Page v1](../cmd/snmp/batch-page.schema.json) 校验。MCP 测试覆盖初始化、工具发现、同一快照翻页、授权版本变更、方法授权及输入限制。

本轮另对 66 页实际 CLI 输出按单设备或批量、v1 或 v2 逐页校验，均通过对应 [JSON Schema](tools-v2.md)。独立复审另抽验 100 页 CLI 输出，并以 200 组不同端口集合和分页大小核对 `RateReport` 与 `CompareCounters` 的次序、值和缺失证据。两次页面检查可能覆盖相同样例。另用独立 Go 模块离线消费模块压缩包，验证示例和 SDK 对外接口。

## 已知边界

资产、无线、交换和路由等领域根据原生驱动及只读规则选择数据源。当前未对每款硬件、固件、访问控制视图做实机验收。可选的 19 个私有来源依赖额外目录，范围列在[设计说明](design.md)。本轮另外记录了 [10 个尚未内置的对象](migration-v0.4.md#缺少定义的对象)。合成扩展只验证目录路由和返回状态。项目不承诺原 Perl 方法覆盖率或旧输出格式。

## v0.2.0 发布复验

本次独立校验 45 页实际 CLI 输出，覆盖单设备 v1 的 15 页、v2 的 18 页和批量两个版本各 6 页。使用启用格式断言的 jsonschema/v6 v6.0.3 校验四份契约。另使用 `x/mod/zip` 从提交生成模块包，在独立模块缓存中运行根包示例。验证只使用合成数据和本机代理。

| 业务边界 | 回归场景 |
| --- | --- |
| 变更身份与预算 | [同驱动换机](../internal/driver/change_boundary_test.go)、[逐页请求预算](../changes_budget_test.go)、[无标签位漂移](../internal/change/resolution_test.go) |
| 类型与例外 | [目录校验和纯数字读取器](../internal/query/typed_test.go)、[发现及资产选择](../internal/driver/identity_evidence_test.go) |
| 端口与批量 | [原始键和显示文本碰撞](../ports_test.go)、[中断后保留系统字段](../batch_test.go) |
| 路由和定位 | [VRF 重复名称、跨实例冲突和路由索引](../internal/driver/vrf_test.go)、[终端定位](../routing_test.go)、[邻居地址族](../internal/driver/peers_test.go) |

## v0.3.0 发布复验

重新校验了 45 页实际 CLI 输出，单设备与批量的 v1、v2 四份 JSON Schema 均通过。新增五个根包示例，包括[单端口](../example_port_test.go)、[标准和 Cisco BGP](../example_bgp_test.go)、[OSPFv2 和 OSPFv3](../example_ospf_test.go)。

[单端口基准](../port_get_bench_test.go)在相同合成 IF-MIB 上查询最后一个端口。将该测试文件放入 v0.2.0 标签的干净导出目录以复跑旧版。两版均在 Apple M5、darwin/arm64、Go 1.27.5 上使用 `-cpu=1 -benchmem -benchtime=300ms -count=3`，表中为单次调用累计分配量的中位数。先生成输入并完成首次方法绑定，再计量分配和调用次数。

| 接口数 | v0.2.0 Get 分配字节 | v0.3.0 Get 分配字节 | v0.3.0 Get 分配次数 |
| ---: | ---: | ---: | ---: |
| 48 | 180,264 | 15,112 | 201 |
| 2,048 | 9,303,853 | 15,160 | 202 |
| 10,000 | 47,498,800 | 15,184 | 202 |

三种规模下，旧版 `Get` 各遍历 5 列，新版各调用 5 次 `Reader.Read`、零次 `Reader.Walk`，全表 `List` 保持 5 次遍历。这组数据采用标准规则和 1 Gbit/s 端口，无法推算真实设备时延。

- [端口测试](../port_get_test.go)覆盖索引不一致、实例缺失、错误 BER、未录制字段、饱和速率、稀疏合并和自定义索引关联。本机 UDP 代理验证 5 次请求预算可以完成查询，4 次时保留已读字段并返回部分结果。
- [BGP 测试](../bgp_test.go)覆盖标准与 Cisco 选源、地址族、区域号、32 位 AS、管理上下文和混合失败。Cisco 列中断后不会用标准表补行。
- [OSPF 测试](../ospf_test.go)覆盖重复 IP、复合索引、非 Full 状态、缺失地址族、类型错误和中断。含邻居的样例中，v2 遍历 5 列、v3 遍历 6 列，各自使用一次共享预算。

## v0.4.0 发布复验

用 `x/mod/zip` 从提交导出模块，在独立的 Go 模块和空模块缓存中校验依赖并运行 15 个根包示例。另用合成设备复验 CLI 的 45 页输出，单设备 v1、v2 分别 15、18 页，批量各 6 页，四份 JSON Schema 均通过。没有在真实设备上执行 SET。

| 验收范围 | 回归依据 |
| --- | --- |
| 动态查询 | [精确读取与来源](../method_exact_test.go)覆盖枚举越界、原始 BER、实例缺失及回退。指定实体的序列号读取两次，认证状态一次，均无全表遍历。完整的 `Chassis.Get` 样例为 11 次 GET 和一次按实体前缀遍历 |
| 视图与身份 | [能力副本和发现](../platform_test.go)、[SONiC 端口](../internal/driver/sonic_port_test.go)验证只读选择、实例偏移、描述长度和表中断 |
| 桥接与聚合 | [转发表](../internal/driver/forwarding_platform_test.go)、[VLAN 和 PVID](../internal/driver/vlan_platform_test.go)、[终端证据](../internal/endpoint/evidence_test.go)覆盖零桥端口、MLT 碰撞、最大本地索引和不完整映射 |
| 拓扑与地址 | [邻居关联](../internal/driver/neighbor_management_test.go)覆盖 LLDP 原始接口文本、时间冲突、非法长度及 Meraki CDP。[Fortinet](../internal/driver/fortinet_address_test.go)核对 IPv4 的原键、掩码、接口和 VRF |
| 无线与资产 | [SSID](../ssid_test.go)、[MR](../internal/driver/meraki_test.go)、[Instant](../internal/driver/instant_test.go)覆盖二进制名称、BSSID、无线接口分组、主 AP 变化和重复 MAC 来源。[环境](../internal/driver/environment_test.go)覆盖列中断和 Dell 电源索引对齐 |
| 写入边界 | [RapidCity](../internal/change/rapid_satisfied_test.go)覆盖已满足、证据冲突以及审批后的状态漂移 |

合成基准使用 Go 1.27.5、darwin/arm64、Apple M5，参数为 `-cpu=1 -benchmem -count=3`。以 `-benchtime=150ms` 复验 48、2,048 和 10,000 口的标准 `Ports.Get`，每次均为 5 次读取、零次遍历，分配量依次为 15,112、15,160 和 15,184 字节。48 和 2,048 口的快照采集均遍历 21 列，`Lookup` 零分配。

用 `-benchtime=250ms` 复验 5 万条 MAC 的独立 `Forwarding`。1 个和 4,094 个 VLAN 共享 FDB 时，单次分配量中位数分别约 18.2 MB、20.1 MB。转发表为每行保留额外的端口证据，共享 VLAN 集合。单次独立查询跳过原始整列缓存，组合采集仍复用本轮读取。

## v0.5.0 发布复验

沿用 v0.4.0 审查时的 15 个离线用例，开启竞态检测并随机排序后全部通过。下表列出已纳入仓库、可由 `make check` 重复运行的回归测试。

| 验收范围 | 回归依据 |
| --- | --- |
| 带标签成员和审批 | [变更时序](../internal/change/tagged_test.go)、[读取证据](../internal/driver/rapid_tagging_test.go)检查 RapidCity 模式、HP 无标签位和读回漂移。[旧策略](../internal/change/policy_revision_test.go)验证解析、执行与独立核验均拒绝旧计划 |
| 终端与交换 | [入口与聚合](../endpoint_switching_test.go)、[入口来源](../internal/driver/ingress_test.go)、[MLT 身份](../internal/driver/lag_mlt_test.go)和[位图宽度](../internal/driver/port_bitmap_test.go)覆盖无出口行、冲突映射、聚合成员和第 9 个端口缺少字节 |
| VRF | [子网归属](../internal/driver/vrf_subnet_test.go)覆盖跨实例冲突、路由接口 0、来源不支持、中断和同前缀多接口 |
| 方法与无线 | [整列及精确读取](../method_columns_test.go)检查来源范围、枚举、协议例外与批量结果。[SSID](../ssid_test.go)按各自来源校验长度，保留合法的二进制名称 |

从空模块缓存载入候选模块，校验依赖并运行 15 个根包示例。独立调用方通过 `ParsePlan` 验证同一别名业务的 4.2 计划被拒绝、4.3 计划可以解析，另核验超长 SSID 和新增公开字段。CLI 的 45 页合成输出均通过对应的单设备和批量 v1、v2 JSON Schema。

使用 `-cpu=1 -benchmem -count=3 -benchtime=150ms` 复测。48、2,048 和 10,000 口的标准 `Ports.Get` 均为 5 次读取、零次遍历。48 和 2,048 口的端口快照均遍历 21 列，`Lookup` 零分配。5 万条 MAC 共享 FDB 时，1 个及 4,094 个 VLAN 的单次分配量中位数分别约 18.2 MB、20.1 MB。
