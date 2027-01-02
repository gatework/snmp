# 从 v0.3.0 迁移到 v0.4.0

升级仍使用 Go 1.27 和根包 `github.com/gatework/snmp`。优先检查直接访问转发表、保存查询结果以及自定义 `Reader` 的代码。

## 转发端口需要检查状态

`ForwardingEntry.Port` 从 `BridgePort` 改成 `Field[BridgePort]`。旧版的 `if row.Port != 0` 同时丢失了桥端口零和未确认的区别。现在可以这样读取桥端口。

```go
func bridgePort(row snmp.ForwardingEntry) (snmp.BridgePort, bool) {
    return row.Port.Value, row.Port.State == snmp.Present
}
```

| 业务所需的值 | 应检查的字段 |
| --- | --- |
| 设备返回的原始编号 | `RawPort`，与 `Source`、`Index` 一起保存 |
| 桥端口 | `Port`，SONiC 上非零原始接口号可能映射到桥端口 0 |
| 转发接口 | `Interface`，VOSS 的 MLT 保留逻辑接口 |
| 聚合和当时的指定成员 | `Aggregate`、`DesignatedMember`，成员变化不能证明终端直连 |

每项独立检查 `State`。直接序列化 Go 结构的宿主需升级存储格式。旧数据中只有数字 0 时，无法还原是否存在桥端口，需保留未知或重新采集。使用具名字段构造结构体。CLI 及 MCP 的 v1、v2 契约延续原有版本。

`FDBVLANs` 以及标准 VLAN 查询拒绝 VLAN 索引 0 和 4095，接受最大到 4294967295 的设备本地索引。FDB ID 0 仍可有效。`VLANIndex` 不能直接截断为写入用的 `VLANID`，后者限于 1 到 4094。

## 查询、回放和错误处理

- `device.Capabilities().Reads` 提供领域实现和候选主列。通过 `Sample.Completion` 和字段状态判断实际覆盖，动态请求可看 `MethodResult.Attempts`。活动模块增加后，遇到短名冲突请用 `MODULE::object`。[读取规则](methods.md)说明了精确实例、枚举校验和回退条件。
- 回放和自定义读取器请支持实例 GET。`chassis.serial` 读取实体类别和序列号，`access.authenticator_state` 读取指定端口。`Chassis.Get` 只遍历该实体的别名子树。SONiC 的端口读取需要 `ifDescr`，速率比较还需要原生 `ifName`。
- `Switching().PVID(ctx, id)` 返回 `Sample[PortPVID]`，保留来源、原索引和 `Inferred`。入口 VLAN、出口成员关系和无标签发送是三项事实。`Wireless().SSIDs(ctx)` 保留网络名字节、AP、无线接口、BSSID 和槽位。`Neighbor` 可选出稳定的 IPv4、IPv6 和管理 MAC。见[离线示例](../example_domains_test.go)。
- RapidCity 在初次规划时核实 PVID、成员关系和端口模式。先判断 `errors.Is(err, snmp.ErrAlreadySatisfied)`，再判断 `errors.Is(err, snmp.ErrChangeConflict)`。前者也匹配后者。已经满足时无可执行计划。审批后发现状态漂移仍按冲突处理。计划格式 v4、写策略 4.2 和授权边界保持不变，详见[变更说明](changes.md)。

## 与 SNMP::Info 的对应关系

按 [3.986000 至 3.986002 的差异](https://github.com/netdisco/snmp-info/compare/3.986000...3.986002)和[上游变更记录](https://github.com/netdisco/snmp-info/blob/0633523e395cc8e577b96c334be5e79f492f3458/Changes)核对。下表记录 Go 查询的适用范围，测试使用合成输入和回放。

| 上游条目 | Go 侧行为和边界 |
| --- | --- |
| #720、#761 | SwOS 识别 CSS106-1G-4P-1S、CSS326-24G-2S+、CSS610-8P-2S+，保留 MAC 和 PoE 读取。Avaya 媒体网关使用独立只读识别 |
| #723、#775 | Viptela 按产品注册识别型号，缺少服务证据时不推断角色。识别 LANCOM LCOS SX，从 HPE Instant On 描述提取产品信息 |
| #757、#758 | 补全 Extreme、Foundry 的主端口成员。VOSS 区分 MLT、指定成员和桥端口。聚合表中断时不把同号桥端口当成已确认的去向 |
| #759 | SONiC 校验接口实例，反查桥端口。文本形式的位图不能作为二进制成员证据，零 PVID 保持未知。私有成员列待补 |
| #760、#768 | Instant 与 AOS 10 AP 使用 AI-AP-MIB。基础 MAC 优先 BR0，其次 eth0。同优先级冲突报告部分结果。集群中只有唯一匹配的主 AP 可提供 `SerialCandidate`，完整单 AP 清单才可补设备序列号 |
| #762、#763、#770、#773 | Meraki 同时保留 CDP、LLDP。MR 按 aprN 数字顺序关联从索引 10 起每组 15 个槽位，证据不足时不强配。N2270 保留可确认的客户端无线接口。六字符 CDP 名称按文本保留 |
| #767 | FortiOS 7.4、7.6 的旧 IPv4 表允许地址后多一段索引。接口与掩码按原键关联，同一地址的不同归属不会互相覆盖 |
| #769、#771 | 缺少 `sysServices` 时 Juniper、Adtran、PacketFront 仍可用其余身份字段。上游删除的未用 Perl 转换项无需映射为 Go API |
| #772、#776 | Extreme 依次考虑 Q-BRIDGE、EXOS、BRIDGE 和旧厂商表，EXOS 保留 VLAN 证据。VOSS、Passport、Baystack 支持按平台选择 PVID。Extreme 从唯一无标签成员推导时标为 `Inferred` |
| #777 | 管理地址优先普通单播，再按地址数值排序，原始集合保留。SONiC LLDPv1 仅在表完整且端口、远端编号和时间的关联唯一时允许异时匹配，记录 `ManagementKey` 与 `ManagementInferred` |
| #778 | RapidCity 初次规划能区分已满足和冲突，执行仍需授权、复核与读回 |

## 缺少定义的对象

固定的 Netdisco 4.065 目录未提供下列 10 个私有对象的可验证定义。它们与[原有 19 个可选来源](design.md)分开统计。

| 模块 | 待补能力 |
| --- | --- |
| BROADCOM-SONIC-VLAN-MIB | 按 VLAN 和接口索引的标签状态列，上游名 `sonic_vlan_tagged` |
| LANCOM-SWITCHING-MIB | `agentInventoryMachineModel`、`agentInventorySerialNumber`、`agentInventorySoftwareVersion` |
| LCOS-SX-MIB | `lcsSystemInfoModelName`、`lcsSystemInfoSeriesNumber`、`lcsSystemInfoFirmwareVersion` |
| VIPTELA-OPER-SYSTEM | `systemStatusVersion`、`systemStatusServices`、`systemStatusSystemChassisSerialNumber` |

取得可信 MIB 后可用 `WithCatalog` 或 `WithLibrary` 接入，按[扩展目录示例](methods.md#接入一张新表)验证对象、索引和规则，再通过 `Methods` 只读查询。加载扩展不会自动改变内置领域映射或授予写权限。
