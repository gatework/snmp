# 采集协议与失败判读

`snmp.Dial` 为单个目标建立 UDP 连接，默认端口 161、SNMPv2c。拨号成功只说明连接已建立。首次请求才会与代理交换报文。v1 和 v2c 使用 `Community`，v3 使用 `V3Config` 指定 USM 用户、认证、加密和上下文。拨号与后续每次查询各用自己的 `context.Context`。自带 `Reader` 的宿主负责其传输和资源限额。

## 如何确认缺失和遍历完成

每次 GET 请求一个精确实例。每次遍历只沿一列按数字 OID 严格递增。后继越过子树时，须先核对同一响应中其余 OID 的顺序和结束标记，才能确认该列读完。越界行不计入该列预算。空表也需要终止证据。

| 协议与请求 | 可采信的响应 |
| --- | --- |
| v1 GET / GETNEXT | `noSuchName` 必须回显请求中的唯一 OID 和 NULL，且 `error-index=1`。GET 表示该实例缺失，GETNEXT 表示遍历结束。见 [RFC 1157 §4.1](https://www.rfc-editor.org/rfc/rfc1157.html#section-4.1)。 |
| v2c / v3 GET | 必须返回相同的 OID。`noSuchObject` 表示本视图看不到对象，`snmp.Get` 返回 `Unknown` 和 `ErrNoSuchObject`，动态方法标为 `Unsupported`。`noSuchInstance` 表示指定实例 `Absent`。 |
| GETNEXT | 成功时恰好返回一个绑定。v1 只用 GETNEXT 遍历。v2c / v3 的 `endOfMibView` 必须指向请求游标。 |
| GETBULK | 返回数不超过请求的重复数。短页可继续，空页本身不能证实末尾。每个 `endOfMibView` 都要指向最后一个后继，尚无后继时指向请求游标，后面只能重复同一结束标记。见 [RFC 3416 §4.2.3](https://www.rfc-editor.org/rfc/rfc3416.html#section-4.2.3)。 |

为兼容已有设备，v2c / v3 在尚未收到行时，仍接受单独且匹配列根的 `noSuchObject`，标为 `Unsupported`。冲突的结束标记、错误回显和越界的绑定数量会得到 `ErrMalformed`。遍历中断时保留已观测的行，调用方应同时检查错误和 `Completion`，避免用部分数据判定其余行已消失。

使用 `Catalog` 的 `snmp.Get` 和 `snmp.ReadColumn` 在调用解码器之前，先核对显式 BER 标签与对象的 SMI 类型。类型冲突的字段标为 `Invalid` 并返回 `ErrMalformed`，同列其他有效行仍可读取。例如，设备以 Counter32 返回 `sysServices` 时，识别失败并保留标准只读视图。未记录 BER 标签的历史样本沿用原有解码方式。只提供数字 OID 的 `Registry` 没有类型定义，由调用方的解码器判读。

升级时，原来只检查 `Absent` 的调用方还应使用 `errors.Is(err, snmp.ErrNoSuchObject)` 辨别不可见对象。若同时有取消、超时或表中断的错误，保留失败信息。管理地址和基础 MAC 的选择不会用中断的表确认缺失，也不会用备用表掩盖首表的读取失败。

在[受控变更](changes.md)中，`noSuchObject` 表示当前视图无法确认对象。它会阻止基于行缺失的创建，也不能作为删除成功的读回证据。删除后的读回遇到此异常时，结果为 `Uncertain`，需要独立对账。`noSuchInstance` 仍表示指定实例缺失。对缺少异常标签的 v1 和旧录制，保留原有缺失处理。

## 只读重试与预算

- `Timeout` 默认每次尝试 2 秒，`Retries` 默认 0，控制额外的只读请求尝试。GETBULK 的 `MaxRepetitions` 默认 20，上限 255。收到空绑定且错误索引为零的 `tooBig` 时从当前游标减半，减至 5 以下改用 GETNEXT。
- 对支持重启的读取器，整列查询遇到可恢复的 BULK 传输失败或遍历未完成，可从列根用 GETNEXT 重读一次。成功时使用新结果，均失败时保留行数较多的一次并合并错误。协议拒绝、报文格式错误、上下文终止、预算耗尽和已使用 GETNEXT 的失败均不触发重读。[受控 SET](changes.md) 禁止重发。
- 启用同轮列缓存时，GETNEXT 重读成功的完整结果归入原查询，后续强类型和动态投影复用这次观测。强制 GETNEXT 的查询、独立读回及新一轮采集分别隔离。中断的列不进入缓存。
- 借用 `Reader` 的调用方应及时响应 `ctx.Done()`，遍历回调报错即停止。取消后的迟到值无法确认实例存在或缺失，已经返回的有效行可作为部分结果保留。即使读取器同时返回 `ErrMissing` 或 `ErrUnsupported`，调用方也应先检查上下文错误。
- `MaxRequests` 默认 100,000 次，`MaxBytes` 默认接收 64 MiB。按操作计量，重试、v3 引擎发现和重读共享预算。同一目标的授权子上下文还受采集总预算约束。
- `MaxRows` 默认每列 50,000 行。若前缀本身也是一个合法索引，如末项为空的 `IMPLIED`，先 GET 再遍历后继。命中或值无效的精确行均占一行，缺失不占。缓存与重读遵守同一上限。恰好达到上限仍可验证列尾，发现额外行才截断并报告 `ErrBudgetExceeded` 和 `ErrIncomplete`。

## 从 v0.1.0 迁移

用 `errors.Is` 判读错误，复合错误可能同时匹配多项。原先只检查 `ErrTransport` 的调用方应先区分以下情况。

| 依据 | 运维含义 |
| --- | --- |
| `context.Canceled`、`context.DeadlineExceeded` | 上下文取消或截止时间到达。 |
| `snmp.ErrRequestTimeout` | 传输层有请求超时证据，也匹配 `ErrTransport`。仅耗尽尝试次数不足以认定超时。 |
| `snmp.ErrProtocolRejected` | 设备返回拒绝状态，或 v3 引擎返回终止性报告。后一种还匹配 `ErrTransport`。不能据此判定数据缺失。 |
| `snmp.ErrBudgetExceeded` | 已触及行数、请求数或响应字节上限。结合查询范围核对预算。 |

[批量收据](batch.md) 的 `DeviceReceipt.TimedOut` 同时覆盖上下文截止和确认的请求超时。需要区分具体原因时，在交付回调中检查 `DeviceResult.Err`。升级离线模拟器时，按上表补齐 v1 回显和 v2c / v3 结束标记，可参照[报文回归](../internal/protocol/termination_test.go)与[环回验收](../batch_test.go)。
