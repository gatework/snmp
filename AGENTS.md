本模块采用 [Gatework Go 工程规范 v1.4.0（go-standards/STANDARD.md）](https://github.com/gatework/go-standards/blob/v1.4.0/STANDARD.md)。尚未投产，允许调整公开 API。

- 只公开 snmp 根包。Client 管连接生命周期，Device 固定能力选择，查询对象按领域组合。稳定业务使用 Go 类型表达。动态只读入口以当前视图的 MIB 和规则验证后绑定，共用采集会话。禁止全局方法缓存和通过外部规则改变写入身份。
- 默认限定单设备、单管理上下文。New、Wrap 和 Dial 只启用标准能力。Open 在返回前完成 Discover。识别使用三个标准字段，禁止根据只读增强推断扩展写入权限。回放不可访问网络。
- 测试使用合成、脱敏样本或本机环回代理。日志、样本和计划不得包含会话凭据。
- 缺失的 MIB 定义不得推测。中断的表不能当作完整空表。SET 须经过规划、上层授权校验、实时前置检查和读回，未知结果不得自动重试。
- 常规检查运行 `make check`。无网络环境运行 `sh tools/check.sh`。固定输入与重新生成方法见 [维护说明](tools/README.md)。
