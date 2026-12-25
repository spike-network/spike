# 001: 禁止真实节点进入版本控制

Status: Accepted

## Context

真实订阅和节点信息属于凭据及私有基础设施数据。测试、示例、日志或文档一旦
提交，就可能通过 Git 历史、构建产物或公开镜像持续泄漏。

## Decision

1. **临时调试**可以用真实 Surge 配置 / 节点（本机、未跟踪文件）。
2. **绝对不能**把真实 host、用户名、密码、订阅 URL 写进：
   - 单元测试 / 集成测试
   - 文档示例（除非纯占位符）
   - 已提交的 fixture
3. 测试只允许 mock：
   - 域名：`*.example.test`、`example.com`（文档域）、RFC5737 `203.0.113.0/24`
   - 账号：`mock-user` / `mock-pass` / `mock-secret`
4. 真实 conf 用 gitignore：`*.conf`、`*.spp`；仅 `testdata/` 下合成样例可入库。

## Enforcement

- `tests/ci/no_secrets_in_vcs.rs`：通过 `git ls-files` 只扫描已跟踪文件（不会读取本机
  被 ignore 的真实配置），并覆盖 `.conf`、`.dconf`、`.sgmodule`、`.spp` 等
  profile 格式；高风险域名/标记命中即 fail。
- 若误提交：立刻改密/轮换订阅，并 `git filter-repo` / `filter-branch` 清洗历史后 `gc --prune=now`。

## Local debugging

```bash
# 真实配置放仓库外或被 ignore 的文件名
spike run -f ./local-profile.conf --mixed-port 6152

# 或
mkdir -p scratch && cp /path/to/local-profile.conf scratch/
spike run -f scratch/local-profile.conf
```
