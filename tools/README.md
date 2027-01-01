# 工程检查

在模块根目录运行。主库依赖已放入 `vendor`。`mibgen` 命令有独立的 go.mod，与库共用 Go 编写的 MIB 编译器。

| 命令 | 检查内容 |
| --- | --- |
| `sh tools/check.sh` | 禁用模块网络访问，运行格式、构建、vet、普通与竞态测试，以及三个目标平台的交叉构建 |
| `make check` | Gatework 规范、依赖、lint、架构、竞态、govulncheck、目录完整性、生成器、离线检查、跨包覆盖和短时模糊测试。工具和漏洞数据库可能需要网络 |
| `make catalog` | 对照锁文件、内嵌目录、驱动源选择和索引编码 |
| `make catalog MIB_INPUTS=../.artifacts` | 使用本地固定源文件再编译，对比目录和生成报告 |
| `make verify-mib-sources MIB_INPUTS=../.artifacts` | 独立重建并检查固定输入，缺少输入时失败 |
| `make coverage` | 使用 vendor 运行跨包覆盖率测试，合并临时 profile 后报告语句总覆盖率 |
| `make fuzz` | 离线运行 8 个目标，每个使用 2 个 worker，默认 3 秒，可用 `FUZZTIME=10s` 调整 |
| `make generator` | 检查独立生成器的模块依赖、vet 和竞态测试 |
| `make modverify` | 校验依赖缓存，在临时目录生成 vendor，用 `verify_vendor.go` 比对后清理 |

原始文件布局及只读目录扩展见 [MIB 编译说明](mibgen.md)。`make check MIB_INPUTS=目录` 可在一次验收中同时启用源文件对比。常规测试使用本地合成数据、回放和本机环回代理，无需设备或凭据。

未指定 `MIB_INPUTS` 时，`make catalog` 和 `make check` 明确报告原始来源未验证。CI 独立任务 `verify-mib-sources` 检出固定提交的 4.065，显式运行 `sh tools/fetch-mib-supplements.sh .artifacts` 下载锁表中的 5 份补充文件并检查摘要，再执行生成器的只读对比。下载脚本只适用于新的暂存目录，要求两个补充目录均不存在。离线检查、库和生成器都不会调用它。

## 快照基准与模糊测试

```sh
export GOWORK=off GOPROXY=off GOFLAGS=-mod=vendor
go test -run '^$' -bench '^BenchmarkReadLeaf$' -benchmem -count=5 ./internal/query
go test -run '^$' -bench '^BenchmarkCounterReport$' -cpu=1 -benchmem -benchtime=150ms -count=10 .
go test -run '^$' -bench '^Benchmark(SampleCounters|BatchCollect)$' -benchmem -benchtime=300ms -count=1 .
go test -run '^$' -bench '^BenchmarkPortSnapshot$' -benchmem -count=5 .
go test -run '^$' -bench '^BenchmarkPortGet$' -cpu=1 -benchmem -benchtime=300ms -count=3 .
go test -run '^$' -bench '^BenchmarkSharedFDB$' -benchmem -count=5 ./internal/driver
go test -run '^$' -fuzz '^FuzzIndexRoundTrip$' -fuzztime 10s .
go test -run '^$' -fuzz '^FuzzParsePlan$' -fuzztime 10s ./internal/driver
```

基准里的 walks/op 表示 Reader.Walk 调用次数。请求数量还受 GETBULK 大小、行数和重试策略影响。完整测试目标见[验收说明](../docs/verification.md)。
