# 从 MIB 到设备业务方法

如果要查询端口状态，优先用 `device.Ports().States(ctx)`。需要追踪双工状态取自哪张表时，用 `device.Methods().Resolve("ports.duplex")`。新增厂商字段可以先按 `MODULE::object` 调用，再用本地规则给它一个业务名。三种入口共享设备的读策略和采集预算。

## 绑定一个已知对象或实例

`device.Methods().Bind(snmp.MethodQuery{Name: "IF-MIB::ifName", Exact: "12"})` 和 `Resolve("1.3.6.1.2.1.31.1.1.1.1.12")` 都绑定接口 12 的名称。对已绑定实例调用 `Read` 或 `Check` 只读取该实例。再次传入 `At` 或 `Prefix` 返回 `ErrMalformed`。标量根和标量的 `.0` 等价，列索引末尾的零必须保留。

数字查询先找最具体的对象定义，再验证完整索引。只有内置 RFC1213-MIB 与 SNMPv2-MIB 七个系统标量中可证明同义的定义才归并。其他同号定义返回 `ErrCatalogConflict`，改用限定符号。未声明的分支、不可读节点和不完整索引不能用于推测其他读取范围。

某些 Cisco overlay 列要求先检查配置和首个 VNI。显式原生遍历不会擅自增加这些读取，返回 `ErrReadRestricted`。如已授权完整服务业务，可选择相应的业务方法。使用 [MethodResults](batch.md) 同时查看逐项失败、实际来源及关联索引。

### 候选来源与实际读取

`Device.Capabilities().Reads` 返回当前领域实现与候选主列的独立副本，无需发包。候选可能是回退表，也可能是互补数据源。未限定模块的短名会在当前视图的活动模块中查找，遇到歧义请使用 `MODULE::object`。

`MethodResult.Attempts` 按实际求值顺序记录来源、精确索引或前缀、行数、完整度和组合算法。来源的 `Fallback` 表示触发切换的原因，可能是 `empty` 或 `unsupported`。缓存命中仍可产生求值记录，因此不能据此计算报文数。原生整数遇到 MIB 枚举范围之外的值时标为 `Invalid`，保留原值和 BER 信息供诊断。

精确查询 `chassis.serial` 先读实体类别，确认主行后只读同一实例的序列号。`access.authenticator_state` 直接读取认证状态实例。读取完整的 `Chassis.Get` 时，只有实体别名映射需要按该实体的前缀遍历。回放样本和自定义 `Reader` 请覆盖这些范围。见[实例与来源测试](../method_exact_test.go)。

这两个方法的整表查询也仅请求上述列。整表和精确读取都按当前 MIB 校验枚举和线类型。主列返回 `noSuchObject` 时保留 `ErrNoSuchObject`，精确实例返回 `noSuchInstance` 时可确定该行缺失。已有实体但序列号列不受支持时，`chassis.serial` 保留实体和 `Unknown` 字段，返回 `Partial` 并报告错误。批量调用应检查每项的 `Conclusive()`。见[整表与批量测试](../method_columns_test.go)。

### Catalyst 1300 双工状态

内置 `ports.duplex` 在标准列不可用或完整空表时可回退到 `ports.mau_duplex`。后者按接口归并 `MAU-MIB::ifMauType` 和 `MAU-MIB::ifMauStatus`。只有两列采集完整、恰好一个 MAU 为 `operational(3)`，其余均为 `standby(4)` 或 `shutdown(5)` 时，才从工作 MAU 的类型推导双工。单个 MAU 也要求明确的运行状态。缺失状态、多个运行单元或未知介质都不能给出确定双工。

从 v0.1.0 迁移时，请为回放和读取授权补齐 `ifMauStatus`。例如查询 `snmp.MethodQuery{Name: "ports.mau_duplex", Exact: "12"}` 时，两列都只遍历接口 12 的子树。业务行按 `Index == "12"` 返回，选中的 `SourceIndex` 可以是 `"12.3"`。检查 `MethodRow.Inputs` 可逐个查看原始符号、复合索引、状态和值，包括无法选定工作 MAU 的情形。确定双工仍需检查 `Value.State == snmp.Present`。

## 接入一张新表

[ARISTA-IF-MIB](https://github.com/netdisco/netdisco-mibs/blob/1dff2274ce5b6bf89524642cb367961550a272ed/arista/ARISTA-IF-MIB.txt#L164-L177) 随 Netdisco 4.065 分发，默认目录未收录。其 `aristaIfErrDisabledReason` 列通过 `IF-MIB::ifIndex` 关联端口。空字符串是合法读值，表示当前没有此类禁用原因。

[arista-read.json](arista-read.json) 声明 `ports.disabled_reason`，仅在 `sysObjectID` 匹配 Arista 企业分支时启用。下面的函数从仓库根目录读取规则。传入完整的本地 4.065 源码目录和已授权的读取器或回放，所需导入为 `context`、`os` 和 `github.com/gatework/snmp`。

```go
func disabledReason(ctx context.Context, reader snmp.Reader, root string,
    index snmp.Index) (snmp.Sample[[]snmp.MethodRow], error) {
    var empty snmp.Sample[[]snmp.MethodRow]
    rules, err := os.ReadFile("docs/arista-read.json")
    if err != nil {
        return empty, err
    }
    lib, err := snmp.LoadLibrary(ctx, snmp.LibraryConfig{
        FS: os.DirFS(root), Modules: []string{"ARISTA-IF-MIB"}, Rules: rules,
    })
    if err != nil {
        return empty, err
    }
    client, err := snmp.New(reader, snmp.WithLibrary(lib))
    if err != nil {
        return empty, err
    }
    defer client.Close()
    device, err := client.Discover(ctx)
    if err != nil {
        return empty, err
    }
    method, err := device.Methods().Resolve("ports.disabled_reason")
    if err != nil {
        return empty, err
    }
    return method.At(ctx, index)
}
```

自管连接可直接使用 `snmp.Open(ctx, cfg, snmp.WithLibrary(lib))` 取得已识别设备。实际服务可在启动时加载一次 `Library` 并在多个客户端间共享。加载只访问本地文件。检查 `lib.Diagnostics()` 中的模块、符号和原因，记录 `lib.Version()` 以区分目录和规则原文。运行时不会重新读取文件。更新规则时重新加载并用新库构造客户端，旧视图和方法仍保持原有选择。

| `LibraryConfig` 字段 | 用法 |
| --- | --- |
| `Base` | 零值使用内置目录。也可传入已验证的目录。客户端的 `WithLibrary` 与 `WithCatalog` 互斥 |
| `FS`、`Modules` | 传入包含导入依赖的本地 `fs.FS` 和要公开的模块名。只使用内置定义时均可省略 |
| `Sources` | 多份文件声明同一模块时，按模块名指定相对路径。例如 `"BFD-STD-MIB": "rfc/BFD-STD-MIB.txt"` |
| `Rules` | 可选的 UTF-8 JSON 字节。编译时同时验证匹配规则和未使用的模板 |

补充定义可来自厂商原始 MIB、Netdisco 后续版本或有授权的本地文件。部署方保留版本、源地址和 SHA-256，按[固定来源与校验流程](../tools/mibgen.md)复核。目录保留模块来源、版本、摘要和导入信息。相同数字 OID 可对应不同模块和索引，不能用外部定义替换同名的既有对象。缺少可靠元数据的对象不能用于构造查询。

## 编写只读规则

下面的独立规则文件使用内置 MIB。模板中定义两种取值方式，C3550 规则继承模板。最后一条演示如何只在指定的测试版本上停用这个自定义方法。

```json
{
  "version": 1,
  "rules": [
    {
      "id": "duplex",
      "methods": {
        "site.duplex": {
          "fallbackOnEmpty": true,
          "sources": [
            {"symbol": "EtherLike-MIB::dot3StatsDuplexStatus",
             "enum": {"halfDuplex": "half", "fullDuplex": "full", "unknown": "unknown"}},
            {"symbol": "CISCO-STACK-MIB::portDuplex",
             "indexBy": "CISCO-STACK-MIB::portIfIndex",
             "enum": {"half": "half", "full": "full", "auto": "unknown", "disagree": "unknown"}}
          ]
        }
      }
    },
    {"id": "stack", "match": {"driver": "layer3.c3550"}, "extends": ["duplex"]},
    {"id": "lab", "match": {"driver": "layer3.c3550", "version": "^lab-"},
     "methods": {"site.duplex": {"disabled": true}}}
  ]
}
```

两个列中的数字 2 分别代表半双工和全双工。`enum` 按各自的 MIB 标签转换为字节串，未映射的标签产生无效值。`indexBy` 需要与源列索引相同的整数列，将原始模块、端口键转换为接口索引。精确查询映射后的接口可能需要先读取关联表。内置 `ports.duplex` 的型号选择见[业务规则](../internal/driver/methods.json)。

- **匹配**　没有 `match` 的定义是模板，只有模板能被 `extends` 引用。`match: {}` 对所有无身份冲突的已识别设备生效。条件取交集。`vendor` 忽略大小写匹配平台供应商，`driver` 匹配读取驱动，`objectID` 按完整 OID 段匹配前缀，`services` 要求包含所有指定比特。`description`、`model` 和 `version` 使用 Go 正则，仅匹配具有相应证据的设备。型号和版本默认由产品目录及描述推导。通过 `client.Discover(ctx, snmp.Evidence{Firmware: "lab-1"})` 传入的已知版本优先。举例来说，`"match":{"vendor":"Arista","model":"^DCS7050","version":"^4[.]29[.]"}` 可将某条规则限定在对应型号与版本。
- **优先级**　层级依次为 `standard`、`vendor`、`series`、`model`、`firmware`。后层覆盖前层，同层较大的 `priority` 优先。可用 `layer` 显式指定，否则分别根据版本、型号或描述、驱动、厂商或企业分支、其余条件推断。模板循环、同级潜在冲突、未知字段、索引或结果类型不一致在加载时拒绝。正则按可能重叠处理。
- **来源**　每项使用 `symbol` 或 `algorithm`。例如 `{"algorithm":"ports.mau_duplex"}` 调用[已注册的 Go 算法](../internal/driver/methods.go)，不能执行脚本。默认按顺序试读，只有当前来源明确不支持时才改用下一个。`fallbackOnEmpty` 还允许完整查询返回空表或缺失标量时回退。精确实例缺失、截断或超时不能据此切换来源。`merge` 独立读取并保留各来源，与 `fallbackOnEmpty` 互斥。
- **领域实现**　`"providers":{"switching":"layer3.huawei"}` 为交换领域选择已有实现。可选领域为 `inventory`、`chassis`、`ports`、`switching`、`routing`、`wireless`、`topology`、`access`、`services` 和 `power`。未指定的领域保留设备原有策略。用 `device.Providers()` 查看显式覆盖。新增业务名只产生动态方法，复杂计算和新的强类型入口需要 Go 实现。
- **保留名称**　可按类型覆盖系统标识、设备型号和版本、端口名称、别名与双工等单值或单列方法。`ports.mau_duplex` 与[复合业务投影](../internal/driver/method_projections.go)可用作算法来源，但不允许用同名规则覆盖或禁用。

## 区分定义、能力与观测

1. `lib.Catalog().Modules()`、`Symbols(module)` 和 `Columns(table)` 列出已知模块、限定符号和可读列。`Methods().Names()` 只列业务名。`Methods().Modules()` 限定短名称的查找范围，规则的 `modules` 可扩充它。重名时用 `MODULE::object` 消除歧义。限定名仍需通过访问性、类型与索引校验。
2. `Resolve` 和 `Describe` 不发请求。描述包含业务类型、索引、匹配规则、声明来源和候选数据源。`Check(ctx)` 会实际执行一次完整读取，`Observed` 表示至少有一个有效观测。完整空表不足以确定远端是否实现该能力。需要数据时直接调用 `Read(ctx)`，避免重复采集。
3. 原生标量使用 `Read`，无需追加 `.0`。表与列支持 `At(ctx, "12")` 精确实例或 `Prefix(ctx, "7")` 复合索引前缀。前缀必须停在分量边界。跨表派生的业务方法可能只支持全量读取。
4. 返回的 `Sample[[]MethodRow]` 同时检查错误和 `Completion`。行键为业务 `Index`，原始证据为 `Symbol`、`SourceIndex` 和 `Raw`。表结果按列返回稀疏单元，合并来源时相同索引可重复。派生值没有单一原值时 `Raw.State` 为 `Unknown`。只有 `Value.State == snmp.Present` 才能解释结果。

业务规则不会授予跨管理上下文的读取权限，不改变原生识别或[写入授权](changes.md)。规则替换的端口证据不能单独证明终端接入。宿主还需独立授权可发布的工具和字段，见[采集及工具契约](collection.md)。

目录中可查到定义的对象也可能缺少可用的协议解码器。例如当前版本无法无损表示 `OPAQUE`，解析这类对象会在发出请求前返回 `ErrUnsupported`。
