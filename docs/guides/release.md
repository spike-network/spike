# Linux 发布物

Spike 的二进制发布面向 Linux。GitHub Actions 为每个版本构建两种架构的静态 musl 压缩包和对应的校验文件。以下以稳定版为例。

- `spike-vX.Y.Z-x86_64-unknown-linux-musl.tar.gz`
- `spike-vX.Y.Z-aarch64-unknown-linux-musl.tar.gz`
- `SHA256SUMS`
- `RELEASE-MANIFEST.json`

每个压缩包包含 `spike` 引擎和 OpenWrt 使用的独立协调器 `spike-apply`。安装支持[在线更新](openwrt-updates.md)的 OpenWrt 软件包后，两者可以分别预检、安装和回退。更新 Core 只替换引擎。

## 发布通道

| 通道 | 标签示例 | 触发方式 |
| --- | --- | --- |
| 稳定版 stable | `v0.1.0` | 推送与 Cargo 版本一致的标签 |
| 测试版 beta | `v0.1.0-beta.1` | 推送与 Cargo 版本一致或在稳定版基础上加 `-beta.N` 的标签 |
| 开发版 dev | `v0.1.0-20261231195930-3dc506c7` | 在 GitHub Actions 的 `Release Linux artifacts` 选择源码分支、选择 `mode=dev`，留空 `tag` |

测试版和开发版都标为 GitHub prerelease，不占用稳定版的 Latest。开发版取 Cargo 的主、次、修订版本，加上构建开始时的 UTC+8 时间（精确到秒）和提交哈希前八位。两个架构使用同一份时间和完整提交。时间用于比较同一基础版本的开发构建，哈希标识源码。压缩包、清单、`spike --version`、`spike-apply --version` 与控制 API 都报告同一个发布版本。

推送 `v*` 标签会自动触发发布，也可以手动选择 `mode=tag` 并输入已有标签。此模式不会创建或移动标签。保留与 Cargo 版本完全一致的其他预发布标签（例如 `v1.0.0-rc.1`）和构建元数据标签。

两个架构都通过验证后，发布任务才会为开发版创建标签。若上次发布中断，重试时只会复用直接指向同一完整提交的同名开发版标签。所有通道都先创建草稿，上传全部文件，再次核对远程标签指向后才公开。上传、核对或发布失败时，工作流会尝试删除本次创建且仍未公开的草稿。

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
"spike-${tag}-x86_64-unknown-linux-musl/spike-apply" --version
```

只下载一个架构时，`SHA256SUMS` 中另一个缺失文件会使完整校验失败。应下载两个 archive，或在 GNU coreutils 环境使用 `sha256sum --check --ignore-missing SHA256SUMS` 并确认输出恰好包含所下载的文件。

`RELEASE-MANIFEST.json` schema v1 记录 tag、version、channel、完整 commit、`SOURCE_DATE_EPOCH`，以及每个 target 的文件名和 SHA-256，供部署自动化在解包前校验目标与来源。`SHA256SUMS` 仍是 archive 的标准校验入口。SHA-256 用于确认下载内容与 GitHub Release 中列出的资产一致，不能替代发布者签名。部署自动化还应固定明确的 tag，不应无条件跟随 `latest`。

## Archive 内容

每个 archive 都有一个与文件名一致的顶层目录，其中包含：

- strip 后、可执行的 `spike` 和 `spike-apply` 静态 Linux 二进制文件；
- `VERSION`：package version、tag、Git commit、Rust compiler、target 和 `SOURCE_DATE_EPOCH`；
- `README.md`、`README.zh-CN.md` 与配置兼容、协议成熟度、容器、systemd、发布说明；
- systemd service、sysusers 和 tmpfiles 配置。

打包阶段固定文件顺序、owner、mode、mtime 和 gzip header；相同 binary、源码文档与 `SOURCE_DATE_EPOCH` 会生成相同 archive。该约束不宣称任意机器编译出的 binary 本身必然逐字节相同。

发布工作流在编译时通过 `SPIKE_RELEASE_VERSION` 注入已校验的版本，通过 `SPIKE_BUILD_GIT_COMMIT` 和 `SPIKE_CORE_COMMIT` 为 CLI 与控制 API 注入同一完整提交，不改写源码或锁文件。本地构建默认使用 Cargo 版本和 Git HEAD，只检查会进入二进制的输入是否有改动。可通过 `SPIKE_BUILD_GIT_COMMIT` 注入 7–40 位十六进制 commit，用 `SPIKE_BUILD_GIT_DIRTY=true|false` 显式标记输入改动。文档或测试的本地修改不会给二进制添加 `-dirty`。

## Maintainer 发布流程

1. 确保主分支 CI 已通过。更改基础版本时同步更新 `Cargo.toml` 和 `Cargo.lock`。开发版按上表手动运行后直接到第 4 步。
2. 创建指向待发布 commit 的规范 tag，例如 `git tag -s v1.0.0`；没有签名环境时可使用 annotated tag，但不应移动已经公开的 tag。
3. 使用 `git push origin v1.0.0` 单独推送 tag。
4. 在 `Release Linux artifacts` workflow 中确认 validate、两种架构 build 和 publish 全部成功。
5. 从公开 Release 重新下载资产，执行 `sha256sum --check SHA256SUMS`，并运行目标架构 binary 的 `--version`。

Workflow 会拒绝 tag/Cargo version 不匹配、非规范 SemVer、tag 未指向触发 commit、已存在同名 draft/Release、缺失或额外 archive，以及非静态 binary。Release notes 由 GitHub 根据上一个 Release 自动生成。

若 runner 在错误清理前被强制终止，可能保留不可见的 draft。确认没有任何资产曾公开后，删除该 draft。稳定版和测试版可从相同、未移动的标签重跑。开发版可重试失败的发布任务，沿用已验证的时间戳和提交。重新手动触发开发版构建会生成新的时间戳。工作流不会覆盖或删除已有标签。

## 随版客户端清单

GitHub workflow 只发布上面的 Linux 资产。其他客户端各自仓库构建，以同一 Core commit 为准，发版前逐项核对：

| 项目 | 版本来源 | 产物 | 构建入口 | 发布前检查 |
| --- | --- | --- | --- | --- |
| Core（Linux） | Cargo 基础版本和通道后缀 | 两个 musl archive、`SHA256SUMS`、`RELEASE-MANIFEST.json` | 推送版本标签或手动触发开发版 | 正式版本有对应 `CHANGELOG.md` 条目，workflow 全绿 |
| OpenWrt `spike` | `PKG_VERSION`、`SPIKE_VERSION` | `spike` ipk/apk | OpenWrt SDK 或 feed | `SPIKE_VERSION` 等于 Core version；两个 `SPIKE_SHA256_*` 取自该 Release 的 `RELEASE-MANIFEST.json` |
| `luci-app-spike` | 随 `spike` 包 | 架构无关 ipk/apk | 同一 feed | `scripts/check.sh` 通过；Control API fixture 与该 Core commit 一致 |
| macOS 客户端 | `Resources/Info.plist` `CFBundleShortVersionString` | 签名 `Spike.app`、`build/Spike.dmg` | `make dmg`（设置 `CODE_SIGN_IDENTITY`） | `codesign --verify --deep --strict`；About 显示的 Core commit 与发布 tag 一致 |
| Windows 客户端 | workspace `Cargo.toml` version | `Spike-windows.zip`（三项 EXE、Wintun、安装器、许可证、`build-info.json`） | Windows 上 `scripts/build-release.ps1` | Wintun 来源与哈希独立核对；签名策略与许可证由维护者确认；真机验收记录 |
| `spike-deck` | `manifest.json` `version` | `dist/` 下扩展 zip | `make package` | 商店上架另需开发者账号与隐私政策 |

客户端各自维护 Control API 模型时，以 `crates/spike-control-types/control-types.schema.json` 为准；macOS 的 `ControlSchemaContractTests` 会按该 schema 检查解码。
