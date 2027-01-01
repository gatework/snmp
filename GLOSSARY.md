# 术语

| 类型 | 含义 |
| --- | --- |
| Client | 一台设备的会话生命周期与当前设备视图 |
| Device | 固定驱动选择的设备视图，采集结果由每次查询返回 |
| Reader | 单一设备与管理上下文的 Read 和 Walk 实现 |
| Scope | VRF、VLAN 或 MST 等逻辑授权范围 |
| Symbol、OID、Index | 模块限定对象名、数字对象标识和行后缀 |
| Sample[T] | 本次查询的数据、覆盖情况与采集时间 |
| Field[T] | 单个值及其状态，Present、Absent、Invalid 或 Unknown |
| IfIndex、BridgePort | 接口编号与桥端口编号，需要显式映射 |
| MediaKey | 接口编号和该接口内的 MAU 序号 |
| VLANIndex、VLANID、FDBID | 读取的 VLAN 表索引、允许写入的 VLAN 标识、转发数据库编号 |
| PortSnapshot | 一轮端口采集及其本地关系索引 |
| BGPPeer | 标准 IPv4 或 Cisco 双栈 BGP 会话，以来源和对端地址索引区分 |
| OSPFNeighbor、OSPFv3Neighbor | OSPFv2、OSPFv3 非虚链路邻居，保留各自的复合索引 |
| Component | 使用厂商表真实键的硬件部件 |
| Plan、Approval | 绑定目标和前置条件的计划、由上层核实的批准凭据 |
