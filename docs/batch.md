# 从授权资产清单采集数据

`BatchCollector` 复用单台设备的 `CollectionQuery`，一次调用只处理宿主选出的资产。查询设备清单用 `Inventory`，采集转发表用 `Learning`，采集地址绑定用 `Bindings`。要知道哪些设备实际返回了某个对象，使用 `Methods`。可以组合这些选择。

## 先看两个不同的问题

```sh
go run ./cmd/snmp batch read ports.duplex
go run ./cmd/snmp batch read IF-MIB::ifName --index 12
go run ./cmd/snmp batch read 1.3.6.1.2.1.31.1.1.1.1.12 --output json
go run ./cmd/snmp batch read Q-BRIDGE-MIB::dot1qTpFdbPort --prefix 7
go run ./cmd/snmp batch inventory
go run ./cmd/snmp batch learning
go run ./cmd/snmp batch bindings
```

首个命令询问“哪些设备的哪些端口在全双工工作”。示例中两台 Cisco 的接口 12 都返回 `full`。C3550 通过 Stack 表的模块端口键 `2.7` 关联到接口 12，C1300 从 MAU 的 `12.3` 得到同一业务值。第三台设备返回完整空表。三台都完成了采集，两台有值。

第二、三个命令只询问“接口 12 的原生名称是什么”。它们读取同一实例，无需身份字段，平台栏可以为空。记录缺失与对象不可见须分别判读。所有示例只读合成数据。代码示例见 [ExampleBatchCollector_Collect](../example_test.go)。

## 宿主如何接入

以下函数接收宿主预先授权的资产与配置。宿主在调用前确认每个资产都允许所选业务、依赖对象及上下文，调用期间保持授权清单不变。通过 `context` 和 `github.com/gatework/snmp` 使用此示例。

```go
func readNames(ctx context.Context, ids []string, assets map[string]snmp.Config,
    save func(context.Context, snmp.DeviceResult) error) (snmp.BatchReport, error) {
    collector := snmp.BatchCollector{
        Dial: func(ctx context.Context, id string) (*snmp.Client, error) {
            cfg, ok := assets[id]
            if !ok {
                return nil, snmp.ErrReadRestricted
            }
            cfg.AllowWrite = false
            return snmp.Dial(ctx, cfg, snmp.WithDeviceID(id))
        },
    }
    return collector.Collect(ctx, ids, snmp.CollectionQuery{
        Methods: []snmp.MethodQuery{{Name: "IF-MIB::ifName", Exact: "12"}},
    }, save)
}
```

工厂可并发调用。每次返回全新、独占的 `Dial` 或 `New` 客户端，绑定相同资产 ID。请勿用 `Open` 预先识别，也不要返回共享客户端。采集器在消费前关闭客户端，包括工厂同时返回客户端和错误的情况。`New` 借用的底层 Reader 仍由宿主管理。可注入同一份不可变 `Library`。不同资产的识别、缓存和预算保持隔离。

默认同时采集 4 台设备。单设备默认 30 秒，从领取任务到取数，包含工厂和识别，不含等待消费的时间。托管连接按每台设备共享识别、正式采集和授权额外上下文的请求、字节预算，行数限制按列计算。外部 Reader 须自行执行传输限额。工厂、读取器和消费回调均需响应取消。

| 请求 | 批量采集器的选择 |
| --- | --- |
| 当前作用域的限定符号或数字 OID | 直接读。未识别的托管设备遍历时保守使用 GETNEXT |
| 业务名、短名称、领域查询或额外作用域 | 先读取标准身份，再按已发布视图绑定查询 |
| 无有效身份信息 | 仅保留当前作用域直接指定的对象，其他项目报告身份缺失 |
| 身份冲突或未知平台 | 采用标准策略，不推测厂商表 |
| 识别未完成、超时、回放缺录或取消 | 保留错误，不触发降级采集 |

`Device.Collect` 仍使用调用方已经取得的视图，不主动重新识别。`Scopes` 表示在当前作用域之外追加采集，可能需要父作用域的映射表。若授权只覆盖一个上下文，直接传入绑定该上下文的客户端。

## 如何对账

1. 批次预检拒绝空清单、重复 ID、空查询和冲突选择器。预检通过后，`BatchReport.Receipts` 为每个输入位置保留一条收据，`Index` 从零开始。目录与索引布局错误归对应设备和方法。
2. 设备完成后按完成顺序串行回调，回调即使遇到设备错误也可以处理部分快照。检查 `DeviceResult.Err`、`Status`、`CloseErr` 和 `Snapshot`。批次返回的错误只表示预检、批次取消或消费失败。
3. 回调返回 nil 才计为 `Delivered`。失败时该项为 `DeliveryFailed`，批次停止派发和回调，取消并等待在途工作。未交付的设备可能已采集完成。批次只保留收据和计数，持久化、补偿与幂等键由宿主负责。
4. 以资产 ID、作用域、请求序号定位一次观测。使用 `MethodResults()` 逐项处理，另遍历 `Scopes()` 检查子结果。保留 `Query`、`Stage`、`Sample.Completion`、时间、目录与规则版本。回放沿用录制时间。

| 证据 | 可以得出的结论 |
| --- | --- |
| `PresentCount() > 0` | 有可用观测，仍可能缺少其他行 |
| `Conclusive()` 且零行，覆盖为 `Complete` | 当前范围完整读完，没有匹配记录 |
| `ErrNoSuchObject` | 当前视图明确不可见。原生查询结论确定，仍保留错误供诊断 |
| `Absent` | 该实例缺失。只有 `Attempts[].NoSuchInstance` 才证明设备明确返回这个例外 |
| `MethodBinding` | 本地无法绑定。即使错误匹配 `ErrUnsupported`，也不能推断设备行为 |
| `Partial`、`Unverified`、取消、借用失败 | 保留已有正证据，不用缺行推断对象被删除 |

`Descriptor.Sources` 是候选。`Attempts` 记录参与的列、关联列及算法，`Fallback` 指明为何尝试下一候选。它反映业务执行，不能用于统计网络报文。`MethodRow.Derived()` 表示保留了业务值但没有对应的单一原始值。例如桥端口 9 可映射为接口 1，两者的索引空间不同。

当一次请求涉及的表都中断时，已交付的系统字段、资产行、端口关系或终端证据仍会使设备状态为 `DevicePartial`。只有识别元数据而没有请求结果时不计为部分成功。空表需有完整遍历依据。

## 工具与结果权限

批量命令使用独立的 [Batch Page v1](../cmd/snmp/batch-page.schema.json)。`counts.complete` 统计采集完成的设备，完整空表也算完成。方法查询另有 `counts.with_values`，统计至少返回一个有效值的设备。有效值可以是零或空字符串，部分采集的有效行也计入。同一设备只计一次，汇总覆盖筛选后的全部页面。

`batch read IF-MIB::ifInErrors` 返回部分结果，编译后的 CLI 退出码为 3。完整观测返回 0，全部失败返回 1，参数错误返回 2，用户取消返回 130。游标用 `--cursor`，每页默认 25 行，最多 100 行。离线 CLI 可重复计算相同的固定样本，在线宿主应直接分页已保存的观测。

MCP 通过 `batch.summary` 按设备汇总，通过 `batch.results` 查看原始索引、值、来源和失败原因。两者仅读取[冻结的脱敏样本](../cmd/snmp/testdata/batch.json)，没有批量采集入口。示例允许查询三台合成设备和 `ports.duplex`、`IF-MIB::ifName`、`IF-MIB::ifInErrors`。每次请求重新核验筛选条件。游标绑定结果、授权版本、操作及筛选条件，不能代替授权。

```json
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"batch.results","arguments":{"device":"switch-01","name":"ports.duplex"}}}
```

宿主只发布审核过的字段和错误类别，避免直接输出底层错误对象、设备配置或未经筛选的管理数据。
