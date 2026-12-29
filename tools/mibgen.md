# 编译和核对 MIB 目录

库默认按需读取内嵌目录，也可以显式加载原始 MIB。运行时加载器与 `internal/cmd/mibgen` 共用 `internal/mibcompile`，使用锁定的 `github.com/golangsnmp/gomib v0.13.2`。生成、校验和扩展均在本地运行，不需要 Perl、Python、Net-SNMP 或设备。

## 固定输入

1. 使用 [netdisco-mibs 4.065](https://github.com/netdisco/netdisco-mibs/tree/1dff2274ce5b6bf89524642cb367961550a272ed) 的原始文件。保留目录结构和换行，确保 Git LFS 文件已经下载。工具会跳过隐藏目录、符号链接和 `EXTRAS`。
2. 从 `internal/cmd/mibgen/supplements.csv` 的每个固定 URL 取得补充文件，按 `file` 列的相对路径存放。可以放在一个目录，也可以对不同目录重复指定 `--extra`。同一路径只能出现一次。来源包括 [LigoWave 与 Tachyon](https://github.com/netdisco/netdisco-mibs/pull/310) 及 [Synology](https://github.com/netdisco/netdisco-mibs/pull/293)。锁表逐份记录 SHA-256。工具不下载这些文件。
3. 从本仓库根目录运行下列命令。请按实际存放位置设置路径。

```sh
inputs="$(cd ../.artifacts && pwd)"
cd internal/cmd/mibgen
export GOWORK=off
go test -race ./...
go run . --mibs "$inputs/snmp-mibs-4065" \
  --extra "$inputs/snmp-mibs-extra-310" \
  --extra "$inputs/snmp-mibs-extra-vendors" --check
```

省略 `--check` 可重新生成。生成器依次检查 `VERSION`、补充来源和所有实际读取文件的 `sources.lock`。仅在逐份复核版本变更后使用 `--refresh-lock` 重写文件哈希。更新 Netdisco 基线时还需修改程序中的版本和提交号。工具按文件中的模块声明选择输入，不依赖文件扩展名。重复的模块名无法唯一匹配，生成器会记录缺失或歧义。

`modules.txt` 选定 366 个模块入口，`supplements.csv` 锁定 5 份补充文件。新增入口时需同时核对模块依赖、定义、访问和索引。工具根据 SMI 导入关系加载依赖。驱动选择和写入授权在业务代码中独立维护。

## 产物与差异

`internal/mib/manifest.json` 保存来源摘要、模块偏移和 OID 前缀。`catalog.bin` 为分模块 gzip 压缩的 JSON 数组。运行时按需加载，目录版本由清单和压缩内容共同计算。标量和列保存定义 OID，读取标量时再添加实例 `.0`。按每个模块的导入闭包独立链接，核对原始声明的表名、行名和 AUGMENTS 链，按顺序核对 INDEX 的来源模块、符号和 IMPLIED。元数据还记录单位、显示提示、原始文件摘要、修订时间及依赖摘要。无法解析、重复同名、类型不明或索引不完整的对象不用于推测布局。产品 OID 对应多个名称时保留各项定义，拒绝推断唯一名称。

- `docs/mib-modules.csv` 汇总各模块的标量、列和注册节点。共 524 个模块，28,894 个标量、66,440 个列、53,132 个注册节点。注册节点包括分支及产品，不能作为可读叶子。
- `docs/mib-issues.csv` 列出缺失模块、未解析引用、排除项和重复注册别名。入口清单中的 `STEELFUSIN-MIB` 缺失，`STEELFUSION-MIB` 作为独立模块存在。问题记录可重复，行数不等于缺失对象数。
- `docs/mib-diagnostics.csv` 按模块与诊断码统计编译器报告的错误。个别厂商文件存在语法或约束问题，能完整解析的其他声明仍会保留。解析成功不能证明具体设备实现了该对象。

## 运行时加载

调用 `LoadLibrary` 时传入本地 `fs.FS`、需要公开的模块名和可选选源映射。目录按声明扫描，导入模块参与链接和校验。多个文件声明同一模块时，选源映射用模块名指定相对文件路径。运行时目录保留同一 OID 的多个限定名称。业务和索引解码均应使用模块限定名。

已有 `MIB_INPUTS` 时，可执行 `go test -count=1 -run TestNetdiscoInputs ./internal/mibcompile`，对照 ARISTA-IF-MIB、IEEE802171-CFM-MIB 和 IEEE8021-SECY-MIB 的实物源文件。

## 添加只读扩展

在同一工具目录运行。基础目录用于查找导入依赖，可另加包含厂商 MIB 的目录。只导出 `--modules` 指定的模块，多个模块以逗号分隔。以下示例需要另外取得相应的 Synology 磁盘 MIB。

```sh
go run . --extension --mibs "$inputs/snmp-mibs-4065" \
  --extra "$inputs/snmp-mibs-extra-vendors" \
  --modules SYNOLOGY-DISK-MIB > extension.json
```

标准输出为 JSON 数组，可用 `snmp.ParseExtension` 解码，再调用 `snmp.DefaultCatalog().Extend(objects)`。请检查两步的错误。导出保留可读叶、已解析的索引信息和注册节点，略过已存在的同名同址企业根。存在未解决引用或关键语法错误的所选模块会被拒绝。扩展目录独立于默认目录，不新增写入授权。
