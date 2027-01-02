# snmp

`github.com/gatework/snmp` 提供单设备 SNMP 业务查询和[授权资产清单的批量采集](docs/batch.md)。调用方用 `Client` 管理会话，用 `Device` 选择端口、交换、拓扑、路由、无线或机箱等业务对象。需要自己处理 MIB 时，也可以直接使用泛型 `Get` 和 `ReadColumn`。

需要 Go 1.27 或更高版本。默认使用内嵌的 Netdisco 4.065 目录，协议由 GoSNMP 实现。可以用纯 Go 加载本地原始 MIB 与设备规则。无需安装 Net-SNMP、Perl 或后台服务。公开接口集中在根包。

```sh
go get github.com/gatework/snmp@v0.4.0
```

从 v0.3.0 升级时，`ForwardingEntry.Port` 改为 `Field[BridgePort]`，请先检查字段状态。见[迁移说明和厂商覆盖范围](docs/migration-v0.4.md)。

从 v0.1.0 升级时，写策略 4.2 要求重新规划并审批所有旧计划。Arista 接入 VLAN 暂停写入，仍可[只读核查](docs/changes.md)。其他接口变化请参阅[迁移说明](CHANGELOG.md#v020)。

## 从一个管理 IP 取得设备

`Open` 使用调用方提供的目标和 SNMP 凭据，自动识别设备。业务代码按需查询端口、VLAN 或资产，无需先填写厂商，也无需自己选择 OID。

```go
func readVLANs(ctx context.Context, ip string, usm snmp.V3Config) (snmp.Platform, snmp.Sample[[]snmp.VLAN], error) {
    client, err := snmp.Open(ctx, snmp.Config{
        Target: ip, Version: snmp.Version3, V3: usm,
    })
    if err != nil {
        return snmp.Platform{}, snmp.Sample[[]snmp.VLAN]{}, err
    }
    defer client.Close()

    device := client.Device()
    vlans, err := device.Switching().VLANs(ctx)
    return device.Platform(), vlans, err
}
```

示例导入 `context` 和 `github.com/gatework/snmp`。使用 v2c 时传入 `snmp.Config{Target: ip, Community: community}`。凭据和协议版本由调用方提供。打开连接时只读取标准身份字段，业务查询才访问对应表。

| 模拟设备 | 同一次 `Switching().VLANs(ctx)` 调用中的选源 | 结果中的差异 |
| --- | --- | --- |
| Cisco C3550 | CISCO-VTP-MIB | 保留 VTP 域号与 VLAN 号 |
| Cisco C1300 | Q-BRIDGE-MIB | 当前表为空时查静态表 |
| TP-Link TL-SG3428 | TPLINK-DOT1Q-VLAN-MIB | 读取厂商 VLAN 描述 |
| 未知或身份冲突 | 标准 VLAN 表 | 不猜测厂商私有列 |

`device.Platform()` 返回推导出的厂商、型号、系统、版本和匹配规则。`device.Identity()` 保留原始识别依据，`device.Capabilities()` 描述选定数据源。三者都不会再访问设备。厂商可能指平台供应商，未知时为空字符串。要读取设备自报的资产和序列号，调用 `device.Inventory(ctx)`。参见[识别与选源设计](docs/design.md)和[本机环回测试](vendor_open_test.go)。

## 先用离线设备试一次

```sh
go run ./cmd/snmp device inventory
go run ./cmd/snmp mib inspect IF-MIB::ifName
go run ./cmd/snmp method describe ports.duplex
go run ./cmd/snmp method read Q-BRIDGE-MIB::dot1qTpFdbPort --prefix 7
go run ./cmd/snmp node locate --ip 192.0.2.10
go run ./cmd/snmp port observe --port eth1 --output json
```

单设备示例提供合成设备 `edge-01`。它在三层接口 101 上观测到 IP 绑定，在桥端口 9 上学习到相同 MAC。桥映射指向接口 1，LLDP 终端证据也指向该接口。表格会把结论、候选和理由分别列出。

## 在多台设备上查询同一对象

```sh
go run ./cmd/snmp batch read ports.duplex
go run ./cmd/snmp batch read IF-MIB::ifName --index 12
go run ./cmd/snmp batch read 1.3.6.1.2.1.31.1.1.1.1.12 --output json
```

这三个命令只访问合成设备。首个按设备型号选择双工状态表，后两个直接读取同一个接口名称实例。Go 调用方用 `BatchCollector.Collect` 向宿主授权的资产发起一次采集。按设备完成顺序处理快照，按清单顺序核对收据。参见[批次、观测证据和 MCP 权限](docs/batch.md)。

## 按设备选择实现

`device.Ports().States(ctx)` 返回归一化的双工状态。需要知道设备返回了哪个原始枚举时，可以直接查同一业务方法。

```go
method, err := device.Methods().Resolve("ports.duplex")
if err != nil {
    return err
}
sample, err := method.Read(ctx)
for _, row := range sample.Data {
    if row.Value.State == snmp.Present {
        fmt.Println(row.Index, row.Symbol, row.SourceIndex, string(row.Value.Value.Bytes), row.Raw)
    }
}
return err
```

解析方法和查看描述不会访问设备。用 `Resolve("IF-MIB::ifName")` 直接选择 MIB 定义，`At(ctx, "12")` 读取精确实例。可通过 `LoadLibrary` 和 `WithLibrary` 给新型号组合已有能力，或增加新的业务字段。详见[运行时加载与设备规则](docs/methods.md)和 [Arista 示例](docs/arista-read.json)。

## 复用一次采集

```go
snapshot, err := device.Collect(ctx, snmp.CollectionQuery{
    Inventory: &snmp.InventoryQuery{Entities: true},
    Endpoints: &snmp.EndpointQuery{},
})
if snapshot == nil {
    return err
}
location := snapshot.Endpoints().LookupIP(netip.MustParseAddr("192.0.2.10"))
if location.Confirmed.State == snmp.Present {
    port, _ := snapshot.Ports().Lookup(location.Confirmed.Value)
    fmt.Println(port.Index, port.Name.Value)
}
return err
```

`EndpointQuery` 会按需读取接口、转发、地址绑定及终端证据。只采集 MAC 表时用 `Learning: &snmp.LearningQuery{}`。拿到部分结果时先检查 `snapshot.Coverage()` 和相关字段状态。设备离线或关闭后仍能查快照。详见[单设备关联与工具契约](docs/collection.md)。

## 选择领域查询

`device.Capabilities().Reads` 可离线查看当前视图为各项查询选定的实现和候选 MIB 对象。实际读取时，用 `Sample.Completion` 判断覆盖程度，逐个检查 `Field.State`。同一个 `Client` 重新发现设备后，旧视图仍保留原先的选择。

- `device.Switching().PVID(ctx, 42)` 读取入口 VLAN。需要确认接入 VLAN 时还要核对出口成员和无标签状态。
- `device.Wireless().SSIDs(ctx)` 保留原始网络名字节及可确认的无线接口、AP 和 BSSID。
- `neighbor.PreferredIPv4()`、`PreferredIPv6()` 和 `PreferredManagementMAC()` 选出稳定的管理地址，保留邻居的完整观测。

三个查询的[可运行示例](example_domains_test.go)均可离线执行。

## 读取端口

已知 ifIndex 时用 `device.Ports().Get(ctx, 42)`。标准视图先核对 `ifIndex.42`，再读描述、名称、别名和速率。只有 `ifSpeed` 达到上限时才读 `ifHighSpeed`。自定义规则按其他索引关联端口时仍需遍历相关列。见[单端口回放示例](example_port_test.go)。

下例由调用方传入连接配置和取消信号。每个选中的关系表在同一轮采集里按接口归并，循环里查找端口无需再次访问设备。

```go
func uplinks(ctx context.Context, cfg snmp.Config, ids []snmp.IfIndex) error {
    client, err := snmp.Open(ctx, cfg)
    if err != nil {
        return err
    }
    defer client.Close()

    device := client.Device()
    sample, err := device.Ports().Snapshot(ctx, snmp.PortQuery{
        State: true, Neighbors: true,
    })
    if err != nil && !errors.Is(err, snmp.ErrIncomplete) {
        return err
    }
    for _, id := range ids {
        row, ok := sample.Data.Observation(id)
        if ok && row.Neighbors.Completion == snmp.Complete {
            fmt.Println(id, len(row.Neighbors.Data))
        }
    }
    return err
}
```

本例用到 `context`、`errors`、`fmt` 和 `github.com/gatework/snmp`。只需标准能力时用 `Dial`。再次调用 `Discover` 会重新读取设备身份并发布新视图，已有视图保持原来的能力选择。重新识别失败时当前视图只开放标准读取。

| 构造方式 | 生命周期与适用场景 |
| --- | --- |
| `snmp.Open(ctx, cfg)` | 自管连接并完成识别。失败时自动关闭连接 |
| `snmp.New(reader)` | 借用实现了 Read 和 Walk 的读取器，适合自定义采集与测试 |
| `snmp.NewReplay(records, coverage, at)` | 构造离线读取器，再交给 New。列根需要声明覆盖状态，标量提供完整实例 |
| `snmp.Wrap(session, maxRows)` | 借用已连接、可独占使用的 GoSNMP 会话 |
| `snmp.Dial(ctx, cfg)` | 自管 UDP 连接，默认只读。使用 v1/v2c 或 v3 USM |

对所有客户端调用 `Close` 会结束视图的生命周期。借来的资源由提供方释放。并发调用需要底层读取器支持并发。

## 查询路由邻居

用 `device.Routing().BGPPeers(ctx)` 读取标准 BGP4 或 Cisco 双栈会话。OSPFv2 和 OSPFv3 分别调用 `OSPFNeighbors(ctx)`、`OSPFv3Neighbors(ctx)`。保留同一地址在不同接口或实例上的邻居。参见[选源、状态与覆盖](docs/routing.md)和 [BGP](example_bgp_test.go)、[OSPF](example_ospf_test.go) 离线示例。

```sh
GOWORK=off GOPROXY=off go test -mod=vendor -count=1 -v -run '^Example(Ports_Get|Routing_)' .
```

## 诊断端口流量、错误和丢弃

用 `WithDeviceID` 绑定资产，分别调用两次 `device.Ports().SampleCounters(ctx, query)`。宿主安排间隔、保存完整样本，再用 `CompareCounters(before, after, limits)` 比较。只对端口身份、连续性、采集窗口和速率上界充分的指标给出差值。可以用以下离线示例比较接口 1 和 2 的判定。

```sh
go run ./cmd/snmp port rates --if-index 1
go run ./cmd/snmp port rates --if-index 2 --output json
```

详见[计数与采样](docs/counters.md)、[协议错误与预算](docs/protocol.md)和 [CLI 与 MCP 证据页](docs/tools-v2.md)。旧命令仍默认使用 v1，选择 v2 可附加 `--result-version 2 --output json`。

## 结果与边界

- `Sample[T]` 同时返回数据、采集时间和完整性。遇到 `ErrIncomplete` 可处理已确认的行，清理历史数据前应检查相关表的 `Completion`。
- `Field[T]` 独立区分已观测、确认缺失、未知和无效。要判断零计数、空 SSID 或 FDB 0 是否有效，请检查 `State`。
- `Device.Scope()` 表示逻辑作用域，`ProtocolContext()` 返回非秘密协议上下文标识。跨作用域采集需显式提供 `WithContextProvider`，离线使用 `WithReplayScopes`。
- 私有目录通过 `DefaultCatalog().Extend` 和 `WithCatalog` 注入。目录扩展只影响读取。缺少可验证的定义时，对应查询返回不支持或部分结果。
- 写入走 `Device.Changes()`。例如 `Plan(ctx, snmp.SetPortAlias(42, "uplink"))` 仅读取前置条件。上层核验批准后，开启写入的受管连接才可执行。当前计划格式 v4、写策略 4.2，旧策略下的所有计划需重新规划和审批。Arista 接入 VLAN 变更已暂停，可用 `Switching().AccessVLAN` 分别核查入口和出口配置。

## 运行与维护

```sh
GOWORK=off go test -mod=vendor -run '^Example' -v .
sh tools/check.sh
make check
```

[可执行示例](example_test.go) · [领域与约束](docs/design.md) · [变更与审批](docs/changes.md) · [验收说明](docs/verification.md) · [工具与生成](tools/README.md) · [版本变更](CHANGELOG.md)

设备领域模型参考 [SNMP::Info 3.986002](https://github.com/netdisco/snmp-info/tree/0633523e395cc8e577b96c334be5e79f492f3458)。保留[上游版权声明](docs/UPSTREAM-LICENSE.txt)、[GoMIB 许可](vendor/github.com/golangsnmp/gomib/LICENSE)及 [GoSNMP 许可](vendor/github.com/gosnmp/gosnmp/LICENSE)。
