# 路由邻居和 VRF 子网

在已有的 `Device` 上取得 `r := device.Routing()`。每个查询只观察当前设备和协议上下文，独立使用一份采集预算。跨设备存储时，保留设备 ID、逻辑作用域以及每行的 `Scope`（协议上下文）、`Source`（状态列）和 `Index`（完整数字后缀）。相同 IP 可以对应多个邻居。

| 根包方法 | 返回数据 | 主列与索引 |
| --- | --- | --- |
| `r.BGPPeers(ctx)` | `Sample[[]BGPPeer]` | `BGP4-MIB::bgpPeerState` 的远端 IPv4 地址，或 `CISCO-BGP4-MIB::cbgpPeer2State` 的地址类型、长度、地址字节 |
| `r.OSPFNeighbors(ctx)` | `Sample[[]OSPFNeighbor]` | `OSPF-MIB::ospfNbrState` 的 IPv4 地址、无编号接口索引 |
| `r.OSPFv3Neighbors(ctx)` | `Sample[[]OSPFv3Neighbor]` | `OSPFV3-MIB::ospfv3NbrState` 的本地 ifIndex、接口实例 ID、邻居路由器 ID |

## VRF 子网的接口归属

`device.Routing().VRF("red").Subnets(ctx)` 按前缀合并地址和直连路由。`VRFSubnet.Interfaces` 按数字升序保留去重后的有效候选。`Interface` 优先返回唯一的地址接口，只有路由来源时取唯一的路由接口。同一优先级出现多个接口时返回 `Unknown`。例如 Fortinet 上两个接口共享前缀时，仍可从候选列表取回两个编号。

路由接口编号为零表示 `Absent`，列不受支持时为 `Unknown`。接口归属与所查 VRF 冲突时返回 `Partial` 和 `ErrMalformed`，冲突接口不会进入候选列表。若连 VRF 成员关系都无法可靠建立，就不能根据该批结果判断子网已消失。

## 如何使用观测

先查看已收到的字段，再把采集错误交给调用方处理。以下函数列出观测到的已建立会话。仅在返回的错误为空且 `Completion == snmp.Complete` 时，才可用本轮结果判断可见表中某个邻居是否消失。

```go
func established(ctx context.Context, device *snmp.Device) (snmp.Completion, error) {
    sample, err := device.Routing().BGPPeers(ctx)
    for _, peer := range sample.Data {
        if peer.State.State == snmp.Present && peer.State.Value == snmp.BGPEstablished {
            fmt.Println(peer.Scope, peer.Source, peer.Index, peer.RemoteAddress.Address)
        }
    }
    return sample.Completion, err
}
```

- 结果按完整索引的数字顺序排列。只有状态列可以产生邻居行，不能从孤立的 AS 号或地址反推邻居。无效的索引不会参与关联。可识别行中的非法枚举保留为 `Invalid`，并报告部分采集。
- 对可选列，明确不支持时字段为 `Unknown`，完整列中缺失的实例为 `Absent`，已读到的零值为 `Present`。列中断时保留有效数据并返回错误。回放必须为遍历的列声明覆盖范围，未录制的列会产生 `ErrOfflineMiss`。
- `Completion` 只描述采集覆盖。BGP 处于 `BGPActive` 或 OSPF 处于 `OSPFTwoWay` 都是可以完整采集的协议状态。判断是否异常还需结合邻居角色与网络设计。

## BGP 选源

`New`、`Wrap` 和 `Dial` 的初始视图使用标准 IPv4 表。`Open` 或 `Discover` 后，路由实现为 `layer3.cisco`、`layer3.ciscoswitch`、`layer3.c3550`、`layer3.c4000`、`layer3.c6500` 或 `layer3.nexus` 的视图优先读取 Cisco 双栈表。只有该状态列明确不支持或完整为空时，才改读标准表。中断、格式错误、未录制或混合失败均不会触发回退。一次查询只使用一个表的字段。

`RemoteAddress` 来自索引。Cisco 地址的类型和区域号保存在 `AddressType` 和 `Zone` 中。标准表的 `RemoteAS` 限于 16 位，Cisco 表可表达完整的 32 位 AS 号。`Identifier` 是对端 BGP Identifier，即使会话使用 IPv6，也用 IPv4 格式表示。`AdminStatus` 表示管理意图，`State` 表示实际会话状态。`EstablishedTime` 为 `time.Duration`，表示在已建立状态的时长或上次离开该状态后的时长。`LastError` 同时保留错误码和子码。

## OSPF 接口与实例

两种 OSPF 查询分别读取标准非虚链路邻居表。两者共用 `OSPFState`，并返回优先级、事件计数和重传队列长度。

- OSPFv2 的 `AddressLessIndex` 为零时表示有编号接口，无法从零值推导本地 ifIndex。非零值标识无编号接口。邻居 `RouterID` 来自独立的 IPv4 格式字段。
- OSPFv3 直接从索引取得 `Interface`、`InstanceID` 和 32 位 `RouterID`。用 `ospfv3NbrAddressType` 的 ipv6(2) 和同一行的 16 字节 `ospfv3NbrAddress` 确认 IPv6 地址。不同接口上相同的链路本地地址保持独立。

## 离线验证

在仓库根目录运行[标准与 Cisco BGP 示例](../example_bgp_test.go)和[两种 OSPF 示例](../example_ospf_test.go)。示例仅访问合成回放。

```sh
GOWORK=off GOPROXY=off go test -mod=vendor -count=1 -v -run '^ExampleRouting_' .
```
