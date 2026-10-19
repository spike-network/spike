# Spike documentation

Spike 文档按用途分为 decision、reference 和 guide。当前实现事实应写入
reference；约束未来实现的选择应写入 decision；需要按步骤执行的工作应写入
guide。一次性调查、审查过程和已完成任务不进入当前文档集。

## Reference

Reference 描述当前产品与运行时合同。行为变化时，应与实现和测试在同一个
commit 中更新。

| 主题 | 文档 |
|------|------|
| 产品范围与非目标 | [Product scope](reference/feature-scope.md) |
| Profile 行为与能力状态 | [Profile compatibility](reference/surge-compatibility.md) |
| 协议成熟度与证据 | [Protocol maturity](reference/protocol-maturity.md) |
| Control API 版本合同 | [Control API](reference/control-api.md) |
| DNS 数据路径 | [DNS](reference/dns.md) |
| 有序规则匹配 | [Routing](reference/routing.md) |
| MTProto 入站 | [MTProto inbound](reference/mtproto-inbound.md) |
| 运行时性能门禁 | [Performance](reference/performance.md) |
| 构建性能与 profile | [Build performance](reference/build-performance.md) |

## Guides

Guide 面向具体任务，按前置条件、执行、验证和恢复顺序组织。

| 任务 | 文档 |
|------|------|
| 检查部署前置条件 | [Doctor](guides/doctor.md) |
| 部署容器 | [Container](guides/container.md) |
| 部署 systemd 服务 | [systemd](guides/systemd.md) |
| 配置 Linux TUN、TPROXY 和网关 | [Linux capture](guides/linux-capture.md) |
| 安装 Windows TUN 服务 | [Windows TUN service](guides/windows-tun-service.md) |
| 构建与发布 | [Release](guides/release.md) |
| 运行互操作、特权和耐久测试 | [Interoperability testing](guides/interop-testing.md) |
| 运行故障注入 | [Fault injection](guides/fault-injection.md) |

## Decisions

Decision 记录已经接受且会约束后续实现的语义。新决定使用下一个连续编号，
只在决定被取代时修改状态并链接替代文档。

| 编号 | 决定 | 状态 |
|------|------|------|
| 001 | [禁止真实节点进入版本控制](decisions/001-no-real-nodes-in-vcs.md) | Accepted |
| 002 | [Requirement 指令只解析和保留](decisions/002-requirement-evaluation.md) | Accepted；platform-only 部分由 006 取代 |
| 003 | [Policy group 失败语义](decisions/003-policy-group-failure-semantics.md) | Accepted |
| 004 | [Proxy test 的计时与失败语义](decisions/004-proxy-test-semantics.md) | Accepted |
| 005 | [DNS 响应生命周期](decisions/005-dns-response-lifetime.md) | Accepted |
| 006 | [Platform-only 标记按当前平台求值](decisions/006-platform-only-markers.md) | Accepted |

## Repository documents

- [README](../README.md) 与 [中文 README](../README.zh-CN.md)：项目入口和快速使用。
- [Changelog](../CHANGELOG.md)：已发布版本的用户可见变化。

## Maintenance rules

1. 一项事实只选择一个 reference 作为权威来源，其他文档使用链接引用。
2. Decision 不承担待办管理；未完成工作不以 Markdown backlog 的形式提交。
3. Guide 中的命令必须可复制执行，并说明失败、验证和清理路径。
4. 文档示例只使用保留域名、保留地址和 mock credential。
5. 不新增 `notes`、`review`、`backlog` 或 `history` 目录。需要保留的一次性材料先放仓库外，提炼出当前事实或决定后再提交。
