# Linux 发布物

Spike 的正式二进制发布面向 Linux，不承诺 macOS、Windows 或其他平台的预编译产物对等。推送与 Cargo package 版本完全匹配的规范 `vX.Y.Z` SemVer tag 后，GitHub Actions 原生构建以下静态-musl archive：

- `spike-vX.Y.Z-x86_64-unknown-linux-musl.tar.gz`
- `spike-vX.Y.Z-aarch64-unknown-linux-musl.tar.gz`

Each Linux archive includes the `spike` engine and the independent `spike-apply`
coordinator for OpenWrt package integration. Core updates replace the engine
binary only. The OpenWrt package manages the coordinator separately.
- `SHA256SUMS`
- `RELEASE-MANIFEST.json`

预发布 tag（例如 `v1.0.0-rc.1`）会创建 GitHub prerelease；带 build metadata 的规范 SemVer tag 也可通过版本校验。两种架构都构建成功并通过验证后，workflow 才创建 draft、上传完整资产并公开 Release。任一 target 构建失败都不会运行发布 job；发布阶段失败会删除 draft，避免向用户暴露不完整资产。

默认由 `v*` tag push 自动触发。维护者也可以在 GitHub Actions 的 `Release Linux artifacts` 页面手动运行 workflow，并输入一个已经存在的规范 SemVer tag；手动入口只负责安全重跑同一条发布链路，不会创建或移动 tag，也不会绕过 tag、Cargo version、commit 或现有 Release 校验。

## 下载与验证

从 [GitHub Releases](https://github.com/spike-network/spike/releases) 下载所需架构的 archive 和同一 Release 中的 `SHA256SUMS`。例如，安装了 GitHub CLI 时：

```bash
tag=vX.Y.Z
gh release download "${tag}" \
  --repo spike-network/spike \
  --pattern 'spike-*.tar.gz' \
  --pattern SHA256SUMS \
  --pattern RELEASE-MANIFEST.json

sha256sum --check SHA256SUMS
jq . RELEASE-MANIFEST.json
tar --extract --gzip --file "spike-${tag}-x86_64-unknown-linux-musl.tar.gz"
"spike-${tag}-x86_64-unknown-linux-musl/spike" --version
```

只下载一个架构时，`SHA256SUMS` 中另一个缺失文件会使完整校验失败。应下载两个 archive，或在 GNU coreutils 环境使用 `sha256sum --check --ignore-missing SHA256SUMS` 并确认输出恰好包含所下载的文件。

`RELEASE-MANIFEST.json` schema v1 记录 tag、version、完整 commit、`SOURCE_DATE_EPOCH`，以及每个 target 的文件名和 SHA-256，供部署自动化在解包前校验目标与来源。`SHA256SUMS` 仍是 archive 的标准校验入口。SHA-256 用于确认下载内容与 GitHub Release 中列出的资产一致，不能替代发布者签名。部署自动化还应固定明确的 tag，不应无条件跟随 `latest`。

## Archive 内容

每个 archive 都有一个与文件名一致的顶层目录，其中包含：

- strip 后、可执行的 `spike` 静态 Linux binary；
- `VERSION`：package version、tag、Git commit、Rust compiler、target 和 `SOURCE_DATE_EPOCH`；
- `README.md`、`README.zh-CN.md` 与配置兼容、协议成熟度、容器、systemd、发布说明；
- systemd service、sysusers 和 tmpfiles 配置。

打包阶段固定文件顺序、owner、mode、mtime 和 gzip header；相同 binary、源码文档与 `SOURCE_DATE_EPOCH` 会生成相同 archive。该约束不宣称任意机器编译出的 binary 本身必然逐字节相同。

构建环境可通过 `SPIKE_BUILD_GIT_COMMIT` 注入 7–40 位十六进制 commit，并以 `SPIKE_BUILD_GIT_DIRTY=true|false` 显式标记 binary inputs 是否有未提交修改。发布 workflow 注入完整 commit 且不设置 dirty；本地未注入时，build script 从 Git 读取 HEAD，并只检查会进入 binary 的 manifest、lockfile、Rust、UI、build script 和 workspace crate 路径。文档或测试的本地修改不会给 binary 添加 `-dirty`，也不会仅因版本探测使 Core 重新编译。

## Maintainer 发布流程

1. 在普通 commit 中更新 `Cargo.toml` 的 package version 和 `Cargo.lock`，并确保主分支 CI 已通过。
2. 创建指向待发布 commit 的规范 tag，例如 `git tag -s v1.0.0`；没有签名环境时可使用 annotated tag，但不应移动已经公开的 tag。
3. 使用 `git push origin v1.0.0` 单独推送 tag。
4. 在 `Release Linux artifacts` workflow 中确认 validate、两种架构 build 和 publish 全部成功。
5. 从公开 Release 重新下载资产，执行 `sha256sum --check SHA256SUMS`，并运行目标架构 binary 的 `--version`。

Workflow 会拒绝 tag/Cargo version 不匹配、非规范 SemVer、tag 未指向触发 commit、已存在同名 draft/Release、缺失或额外 archive，以及非静态 binary。Release notes 由 GitHub 根据上一个 Release 自动生成。

若 runner 在错误清理前被强制终止，可能保留不可见的 draft。确认没有任何资产曾公开后，删除该 draft，再从相同、未移动的 tag 重跑 workflow；不要通过重写公开 tag 修复发布。

## 随版客户端清单

GitHub workflow 只发布上面的 Linux 资产。其他客户端各自仓库构建，以同一 Core commit 为准，发版前逐项核对：

| 项目 | 版本来源 | 产物 | 构建入口 | 发布前检查 |
| --- | --- | --- | --- | --- |
| Core（Linux） | `Cargo.toml` workspace version | 两个 musl archive、`SHA256SUMS`、`RELEASE-MANIFEST.json` | 推送 `vX.Y.Z` tag | `CHANGELOG.md` 已有同版本条目；workflow 全绿 |
| OpenWrt `spike` | `PKG_VERSION`、`SPIKE_VERSION` | `spike` ipk/apk | OpenWrt SDK 或 feed | `SPIKE_VERSION` 等于 Core version；两个 `SPIKE_SHA256_*` 取自该 Release 的 `RELEASE-MANIFEST.json` |
| `luci-app-spike` | 随 `spike` 包 | 架构无关 ipk/apk | 同一 feed | `scripts/check.sh` 通过；Control API fixture 与该 Core commit 一致 |
| macOS 客户端 | `Resources/Info.plist` `CFBundleShortVersionString` | 签名 `Spike.app`、`build/Spike.dmg` | `make dmg`（设置 `CODE_SIGN_IDENTITY`） | `codesign --verify --deep --strict`；About 显示的 Core commit 与发布 tag 一致 |
| Windows 客户端 | workspace `Cargo.toml` version | `Spike-windows.zip`（三项 EXE、Wintun、安装器、许可证、`build-info.json`） | Windows 上 `scripts/build-release.ps1` | Wintun 来源与哈希独立核对；签名策略与许可证由维护者确认；真机验收记录 |
| `spike-deck` | `manifest.json` `version` | `dist/` 下扩展 zip | `make package` | 商店上架另需开发者账号与隐私政策 |

客户端各自维护 Control API 模型时，以 `crates/spike-control-types/control-types.schema.json` 为准；macOS 的 `ControlSchemaContractTests` 会按该 schema 检查解码。
