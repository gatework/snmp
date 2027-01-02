# 端口流量、错误和丢弃诊断

宿主为每台资产确定授权范围、采样时机、保存期限和可信上界。SDK 采一轮，比较两个已完成的观测窗口，过程中没有定时器、后台采集或隐式持久化。可直接运行[离线 Go 示例](../example_test.go)。

```sh
GOWORK=off go test -run '^ExampleCompareCounters$' -v .
go run ./cmd/snmp port rates --if-index 1
go run ./cmd/snmp port rates --if-index 2 --output json
```

## 从单次读数迁移

`Ports.Counters(ctx, ids...)` 仍适合仅显示原始计数。指定接口只读取目标实例，空选择采集整表。`Ports.SampleCounters` 额外读取端口名、计数连续性和代理运行时间，供跨轮比较。两者复用同一份列定义和宽度校验。组装客户端时用 `snmp.WithDeviceID(assetID)` 绑定宿主核实过的稳定资产号，按授权的逻辑作用域和非秘密协议上下文分别存储。

```go
func sample(ctx context.Context, d *snmp.Device) ([]byte, error) {
    s, readErr := d.Ports().SampleCounters(ctx, snmp.CounterQuery{
        Interfaces: []snmp.IfIndex{7, 8},
    })
    if s.Len() == 0 && readErr != nil {
        return nil, readErr
    }
    data, encodeErr := json.Marshal(s)
    return data, errors.Join(readErr, encodeErr)
}
```

以上例子用到 `context`、`encoding/json`、`errors` 和 `github.com/gatework/snmp`。宿主可以保留有读数的部分结果和对应错误，避免用不完整的快照清除原有记录。单设备或批量组合查询选用 `snmp.CollectionQuery{Counters: &snmp.CounterQuery{}}`，在每台设备的 `CollectionSnapshot.Counters()` 取得该轮样本。空指针表示没请求该业务。批量查询沿用业务识别和授权流程，调度和历史归宿主。

```go
func compare(previous []byte, current snmp.CounterSnapshot,
    limits []snmp.CounterBound) (snmp.CounterComparison, error) {
    before, err := snmp.ParseCounterSnapshot(previous)
    if err != nil {
        return snmp.CounterComparison{}, err
    }
    return snmp.CompareCounters(before, current, limits)
}
```

`CompareCounters` 只读输入，按 `ifIndex` 线性合并两个有序样本。每项包含 `Before`、`After`、`Reason`，失配端口也保留单侧观测。用 `Delta.State == snmp.Present` 判断是否确定，零增量同样有效。`PerSecond` 对字节、包和错误分别表示字节每秒、包每秒和事件每秒。仅字节计数额外给出 `BitsPerSecond`。错误、丢弃、未知协议各为独立的计数，直接相加会有重复统计风险。

## 证据与判断顺序

| 范围 | 通过条件 | 缺失或冲突时 |
| --- | --- | --- |
| 资产与上下文 | 同一非空设备 ID、逻辑作用域及协议上下文 | 不同返回 `ErrCounterScope`，均无 ID 返回 `missing_device_id` |
| 时间 | 两个窗口顺序正确、互不重叠，四次 `sysUpTime` 与窗口允许的时间差相符 | 拒绝时间倒退、无法排除重启、TimeTicks 回绕或缺失 |
| 端口 | 两次接口枚举完整，`ifIndex` 相同，前后四次原生 `ifName` 完全相同且有非空白字符 | 端口未配对、标识变化或检查不全时保留原值 |
| 连续性 | 前后四次 `ifCounterDiscontinuityTime` 均可用且相同，显式零有效 | 缺失或变化时该口全部指标不确定 |
| 单个指标 | 两次读取完成、源对象和位宽一致、数值有效 | 单列异常只影响该指标。设备明确不支持或实例确认缺失时才回退到低容量列 |
| 上界 | 对应上界有依据，增量有唯一解，中点速率也在上界内 | 缺少上界、超过上界或可能多转一圈时不给确定差值和速率 |

端口列来自 [IF-MIB](https://www.rfc-editor.org/rfc/rfc2863.html)，包含收发字节、单播、多播、广播、错误、丢弃和接收未知协议共 13 个指标。设备必须按 MIB 语义维护连续性标记。入口显示别名、外部规则重命名和速率协商值都不能证明端口身份。资产替换、端口重建且复用名称或采集主机时钟异常时，宿主应断开历史序列并重建基线。

[sysUpTime](https://www.rfc-editor.org/rfc/rfc3418.html) 表示网络管理子系统的运行时间。每轮在读取接口和计数之前、之后分别采集。窗口内的实际读数时刻未知，按 [TimeTicks](https://www.rfc-editor.org/rfc/rfc2578.html#section-7.1.8) 允许一个百分之一秒的量化误差。末次运行时间未覆盖两轮完整跨度时也拒绝推断。主机与代理时钟长时间漂移可能产生保守的不确定结果。

接口枚举的 `IndexCompletion()` 独立于单个计数列的覆盖。标准视图中，如果 `ifIndex.2` 返回 `1`，设备的接口映射存在冲突，整轮身份无法确认。已经取得的自洽行仍可查看。SONiC 端口实现按校验通过的 `ifDescr` 实例编号枚举，描述超过 255 字节时拒绝该行。速率比较仍要求四次原生 `ifName` 完全一致。只有某个计数列中断时，其他列仍可独立参加比较。自定义 `Reader.Walk` 先返回行再中断，样本会把该列记为部分覆盖。持久化保留单元和覆盖状态，原始错误仍由宿主单独记录。

## 如何提供速率上界

`CounterBound.Interface` 对应一个接口。`MaxBitsPerSecond` 约束每个方向的字节流量，`MaxEventsPerSecond` 约束每个方向每一项包和事件计数。两个值独立，零表示无可靠依据。同一接口不能重复声明。宿主需核实上界在两个采样窗口和中间全部时间内有效，包括突发、链路聚合成员和协商速率变化。无法证明时将对应值留零。SDK 不从 `ifSpeed`、`ifHighSpeed` 或最小帧长推导事件上界。

设 `d` 为两个无符号计数之差对 `2^width` 取模，`Tmax` 为第一轮开始到第二轮结束的秒数，`L` 为上界乘以 `Tmax`，字节指标还要除以 8。仅当 `d ≤ L < d + 2^width` 时存在唯一增量。实现通过 128 位整数乘积比较，避免浮点舍入和 64 位溢出。即使第二次读数上涨，也可能已多次回绕。

`MinInterval` 是第一轮结束到第二轮开始的时差。`Interval` 取两个窗口中点间隔，用作平均速率的估计分母。若该估计会超过上界，结果标为 `bound_exceeded`。窗口过宽时，可减少每次读取的接口数，或由宿主调整周期。

## 存储与发布

- 用 `json.Marshal` 生成完整的样本文档 v1。64 位原值以十进制字符串存储，时间统一为 UTC。`ParseCounterSnapshot` 和 `json.Unmarshal` 均检查版本、索引顺序、来源、宽度、字段状态及规范编码。空白可变，字段顺序和字面量应原样保留。建议按字节或文本保存，避免数据库重排键名、损失精度。
- 文档含原生端口名和资产标识。宿主负责输入大小限制、权限、完整性和来源核验。解析器能验证结构，无法鉴定样本真伪。存储时可同时记录上界依据及其版本。
- 发布给工具时使用 `s.CounterReport()` 或 `snmp.RateReport(before, after, limits)`，再调用 `PageV2`。原始读数直接按页投影。速率报告先按有序接口索引配对并复制上界，翻页时仅对所需指标计算差值。多个调用方可以并发读取同一报告。按授权过滤并绑定快照标识，上界改变时换用新标识。详见[工具契约](tools-v2.md)。分页结果只展示已授权信息，恢复样本需要原始文档。
