# 在 CLI 和 MCP 中查看采集证据

旧命令的 JSON 默认保持 v1。需要按来源、索引或采样窗口核查数据时，在单设备和批量命令上选择 `--result-version 2 --output json`。新增的端口计数与速率只提供 v2。所有示例使用本地合成数据。

```sh
go run ./cmd/snmp method read switching.forwarding --result-version 2 --output json
go run ./cmd/snmp batch read ports.duplex --result-version 2 --output json
go run ./cmd/snmp node locate --ip 192.0.2.10 --result-version 2 --output json
go run ./cmd/snmp port counters --if-index 1 --output json
go run ./cmd/snmp port rates --if-index 1
go run ./cmd/snmp port rates --if-index 2 --limit 1 --output json
```

| 用途 | v1 | v2 |
| --- | --- | --- |
| 单设备 | [结果页](../result-page.schema.json) | [证据页](../result-page-v2.schema.json) |
| 批量 | [批量页](../cmd/snmp/batch-page.schema.json) | [批量证据页](../cmd/snmp/batch-page-v2.schema.json) |
| Go | `report.Page(req)`、`snmp.ResultSchema()` | `report.PageV2(req)`、`snmp.ResultSchemaV2()` |

## 怎样读一行

- `index` 表示业务索引，`source`、`source_index` 标识原始表项。示例里两台交换机的接口 12 分别对应 `2.7` 和 `12.3`。`derived` 指出算法派生值。复合方法在 `inputs` 中列出其保留的原始对象、索引和状态，不输出这些输入的原值。v2 的 `batch.learning` 和 `batch.bindings` 与对应单设备报告一样保留原始表索引。
- `exact` 和 `prefix` 是请求条件。`stage` 和 `attempts` 展示实际选源、回退和失败类别。`catalog_version` 和 `rules_version` 记录该次绑定所用版本。`issue` 保留有限类别，如 `request_timeout` 和 `protocol_rejected`，避免把底层错误消息转给工具。
- 读取方法时，完整空表会产生 `coverage` 行并标为 `empty`。实例缺失、未知和无效值分别用 `absent`、`unknown` 和 `invalid` 表示。批量页对每个选择独立计算状态，筛选一个方法时同设备的其他方法失败不会污染结果。
- 定位时检查结论行的 `state`、`trust` 和 `barriers`。缺少 `trust` 时没有可信结论。LLDPv2 邻居保留 `lldpv2_agent`，`nearest_bridge` 为真才具备本地代理资格。该字段缺失表示证据不足。端口角色、候选与确认接入分开表达。
- `completion` 表示采集完整度。`next` 表示还有下一页。默认每页 25 行，最多 100 行，紧凑 JSON 上限 64 KiB。单设备超大行会消耗一个位置并产生 `row_too_large` 警告。问题摘要按领域去重，逐项覆盖情况见 `CollectionReport`。
- 批量页若遇到单页装不下的记录，用 `issue=row_too_large` 的 `coverage` 行保留设备和缺口。对应设备不会计为完整，其他设备仍可继续翻页。各页 `counts` 统一按可交付的结果统计。

## 怎样核查端口速率

示例给接口 1 提供 1 Gbit/s 流量上界和每秒 1000 万事件的上界。60 秒内接收 60000 字节，得到 1000 字节/秒、8000 位/秒。接口 2 的原值完整，但没有可信上界，故 `state=unknown` 且 `counter.reason=missing_bound`，不会写出差值或速率。宿主应按资产实际授权和可验证证据提供界限。

`counter` 中的 `value`、`previous_value`、`delta`、速率上界和 TimeTicks 均为十进制字符串，保留 64 位整数精度及真实零值。未取得的字段省略。当前来源在行级 `source`，前次来源在 `counter.previous_source`。源的位宽、状态和完整度也分别保留。仅一侧有该接口时仍返回可用原值与 `unpaired_interface`。

`guard` 和 `previous_guard` 分别展示两次采样开始和结束时的 uptime、计数中断时间以及各窗口内的身份稳定性。TimeTicks 单位为百分之一秒。两端的端口名称均可确认稳定时，`identity_match` 表示是否相同，原始名称不随诊断发布。`interval_seconds` 采用窗口中点间隔，另有 `min_interval_seconds` 和 `max_interval_seconds`。只有确认差值时才给出原单位的 `per_second`，字节指标另有 `bits_per_second`。

## 宿主接入

宿主安排采样、保存快照、检查授权和分配快照 ID。使用 `after.CounterReport()` 构造单采样视图。双采样可复用下面的入口。调用时传入同一资产和上下文中保存的两次采样，以及覆盖整个测量窗口的界限。

```go
func ratePage(before, after snmp.CounterSnapshot, limits []snmp.CounterBound,
    revision, cursor string) (snmp.ResultPageV2, error) {
    report, err := snmp.RateReport(before, after, limits)
    if err != nil {
        return snmp.ResultPageV2{}, err
    }
    return report.PageV2(snmp.PageRequest{
        Device: after.DeviceID(), Snapshot: revision, Cursor: cursor,
    })
}
```

多页场景应保存构造好的报告并重复调用 `PageV2`。方法查询可用 `MethodResult.Project` 和 `snmp.EvidenceReport` 发布宿主允许的列。宿主应显式审查业务名、原始对象、索引、值及其依赖可见范围。传入空格式化函数只隐藏值。快照、授权、上下文、采样界限或筛选条件变化后应更新版本或过滤标识。每页重新授权。游标绑定操作、版本、过滤条件、逻辑作用域及协议上下文。协议上下文重新映射后应从第一页开始。通过 `WithDeviceID` 绑定资产的采集报告只接受相同的 `PageRequest.Device`，错误标签返回 `ErrPage`。宿主自行组装的 `EvidenceReport` 与没有绑定资产的采集仍由宿主核对设备身份。

离线 MCP 的 `port.counters` 和 `port.rates` 只允许查询冻结的 `edge-01` 结果。可用参数为 `device`、`if_index`（1 或 2）、`limit`、`cursor`。工具不接受地址、凭据、采样文件、采样间隔或速率界限。已有工具继续公布 v1 输出契约。可通过 `go run ./cmd/snmp mcp` 启动 stdio 示例。

合成录制的回归测试会从两次本地回放重算并逐字节比对。仅在审核预期变更后更新录制。

```sh
go test ./cmd/snmp -run '^TestCounterRecording$'
go test ./cmd/snmp -run '^TestCounterRecording$' -args -update-counter-fixture
```
