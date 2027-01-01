# Core 命令行发布物

在同一个 GitHub Release 中按系统和处理器选择命令行程序。Intel 和 AMD 64 位处理器选择 `x86_64`，Apple 芯片与 Windows on Arm 选择 `aarch64`。以下以稳定版为例。

- `spike-vX.Y.Z-x86_64-unknown-linux-musl.tar.gz`
- `spike-vX.Y.Z-x86_64-unknown-linux-musl-mimalloc.tar.gz`
- `spike-vX.Y.Z-aarch64-unknown-linux-musl.tar.gz`
- `spike-vX.Y.Z-aarch64-unknown-linux-musl-mimalloc.tar.gz`
- `spike-vX.Y.Z-x86_64-pc-windows-msvc.tar.gz`
- `spike-vX.Y.Z-aarch64-pc-windows-msvc.tar.gz`
- `spike-vX.Y.Z-x86_64-apple-darwin.tar.gz`
- `spike-vX.Y.Z-aarch64-apple-darwin.tar.gz`
- `SHA256SUMS`
- `RELEASE-MANIFEST.json`

Windows 和 macOS 压缩包分别提供 `spike.exe` 和 `spike`，均内置 Web 面板，使用系统分配器。Windows 版静态链接 C 运行库，无需另装 Visual C++ 可再发行组件。图形客户端由各自的项目单独发布。

每个 Linux 压缩包包含 `spike` 引擎和 OpenWrt 使用的独立协调器 `spike-apply`。安装支持[在线更新](openwrt-updates.md)的 OpenWrt 软件包后，两者可以分别预检、安装和回退。更新 Core 只替换引擎。

## 选择内存分配器

Linux 同一架构的两个压缩包使用不同的内存分配器，其他功能和配置相同。

- 不带后缀的默认版使用 musl 自带的分配器，内存回收得更彻底，适合内存小的设备。不确定时选它。
- 带 `-mimalloc` 的使用 mimalloc，新建连接和处理小请求更快、更省 CPU，但流量高峰过后留下的内存更多，适合连接多、CPU 吃紧的设备。

以下对比使用 12 线程 x86_64 Linux，负载程序、代理和源站都在同一台机器的回环地址上。前五行使用 4 个并发。两个版本交替各运行三轮，取中位数：

| 指标 | 默认版 | mimalloc 版 |
|---|---:|---:|
| 新建 SOCKS5 连接 | 8900/s | 11700/s |
| 每条新 SOCKS5 连接的 CPU | 500 µs | 360 µs |
| 新建 HTTP CONNECT 连接 | 7000/s | 12100/s |
| 小请求 | 6400/s | 8800/s |
| 上述负载下的内存峰值 | 31 MB | 39 MB |
| 2000 条空闲 HTTP 连接 | 166 MB | 152 MB |
| 这些连接关闭后 | 39 MB | 67 MB |

ARM64、TUN 和加密节点没有做性能对比，实际差距以自己的设备为准。

`spike api-info` 的 `allocator` 字段报告当前引擎使用的分配器：默认版为 `system`，另一版为 `mimalloc`。换用另一版时，用对应压缩包里的 `spike` 替换现有文件并重启，配置和状态目录不变。OpenWrt 的在线更新会[保持已安装的分配器](openwrt-updates.md)。

从源码构建时，用 `cargo build --release --package spike-app --features mimalloc` 选择 mimalloc。该 feature 只在 Linux 上生效。

## 发布通道

工作流使用 GitHub 托管的运行器。Linux 版在 Ubuntu 上构建，ARM64 交叉编译后用 QEMU 验证。Windows 和 macOS 版在对应系统与架构上构建并运行 `--version` 和 `api-info`。所有压缩包统一在 Ubuntu 上生成。打包前使用 `llvm-readobj` 检查两个 Windows 程序的 DLL 导入表，发现动态 C 运行库依赖即停止发布。

| 通道 | 标签示例 | 触发方式 |
| --- | --- | --- |
| 稳定版 stable | `v0.1.0` | 推送与 Cargo 版本一致的标签 |
| 测试版 beta | `v0.1.0-beta.1` | 推送与 Cargo 版本一致或在稳定版基础上加 `-beta.N` 的标签 |
| 开发版 dev | `v0.1.0-20261231195930-3dc506c7` | 在 GitHub Actions 的 `Release Spike artifacts` 选择源码分支、选择 `mode=dev`，留空 `tag` |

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

只下载其中一个 archive 时，`SHA256SUMS` 中缺失的其他文件会使完整校验失败。应下载全部 archive，或在 GNU coreutils 环境使用 `sha256sum --check --ignore-missing SHA256SUMS` 并确认输出恰好包含所下载的文件。

`RELEASE-MANIFEST.json` schema v1 记录 tag、version、channel、完整 commit、`SOURCE_DATE_EPOCH`，以及每个 target 的文件名和 SHA-256，供部署自动化在解包前校验目标与来源。mimalloc 版的 target 带 `-mimalloc` 后缀，例如 `x86_64-unknown-linux-musl-mimalloc`，`VERSION` 文件同样如此。`SHA256SUMS` 仍是 archive 的标准校验入口。SHA-256 用于确认下载内容与 GitHub Release 中列出的资产一致，不能替代发布者签名。部署自动化还应固定明确的 tag，不应无条件跟随 `latest`。

## Archive 内容

每个压缩包都有独立的顶层目录，包含命令行程序、两种语言的 README、配置兼容与协议成熟度文档、发布指南和 `VERSION`。其中 `VERSION` 记录版本号、标签、提交、Rust 编译器版本、目标和 `SOURCE_DATE_EPOCH`。

Linux 版还包含 `spike-apply`、容器和网络接管指南、systemd 文档及 service、sysusers、tmpfiles 配置。

打包阶段固定文件顺序、owner、mode、mtime 和 gzip header；相同 binary、源码文档与 `SOURCE_DATE_EPOCH` 会生成相同 archive。该约束不宣称任意机器编译出的 binary 本身必然逐字节相同。

发布工作流在编译时通过 `SPIKE_RELEASE_VERSION` 注入已校验的版本，通过 `SPIKE_BUILD_GIT_COMMIT` 和 `SPIKE_CORE_COMMIT` 为 CLI 与控制 API 注入同一完整提交，不改写源码或锁文件。本地构建默认使用 Cargo 版本和 Git HEAD，只检查会进入二进制的输入是否有改动。可通过 `SPIKE_BUILD_GIT_COMMIT` 注入 7–40 位十六进制 commit，用 `SPIKE_BUILD_GIT_DIRTY=true|false` 显式标记输入改动。文档或测试的本地修改不会给二进制添加 `-dirty`。

## Maintainer 发布流程

1. 确保主分支 CI 已通过。更改基础版本时同步更新 `Cargo.toml` 和 `Cargo.lock`。开发版按上表手动运行后直接到第 4 步。
2. 创建指向待发布 commit 的规范 tag，例如 `git tag -s v1.0.0`；没有签名环境时可使用 annotated tag，但不应移动已经公开的 tag。
3. 使用 `git push origin v1.0.0` 单独推送 tag。
4. 在 `Release Spike artifacts` 工作流中确认版本校验、六个目标的构建、打包和发布全部成功。两个 Linux 目标各产出默认版和 mimalloc 版。
5. 从公开 Release 重新下载资产，执行 `sha256sum --check SHA256SUMS`，并运行目标架构 binary 的 `--version`。

Workflow 会拒绝 tag/Cargo version 不匹配、非规范 SemVer、tag 未指向触发 commit、已存在同名 draft/Release、缺失或额外 archive，以及非静态的 Linux 二进制文件。Release notes 由 GitHub 根据上一个 Release 自动生成。

若 runner 在错误清理前被强制终止，可能保留不可见的 draft。确认没有任何资产曾公开后，删除该 draft。稳定版和测试版可从相同、未移动的标签重跑。开发版可重试失败的发布任务，沿用已验证的时间戳和提交。重新手动触发开发版构建会生成新的时间戳。工作流不会覆盖或删除已有标签。

## 随版客户端清单

GitHub workflow 只发布上面的 Linux 资产。其他客户端各自仓库构建，以同一 Core commit 为准，发版前逐项核对：

| 项目 | 版本来源 | 产物 | 构建入口 | 发布前检查 |
| --- | --- | --- | --- | --- |
| Core 命令行 | Cargo 基础版本和通道后缀 | Linux、Windows、macOS 共八个压缩包、`SHA256SUMS`、`RELEASE-MANIFEST.json` | 推送版本标签或手动触发开发版 | 正式版本有对应 `CHANGELOG.md` 条目，workflow 全绿 |
| OpenWrt `spike` | `PKG_VERSION`、`SPIKE_VERSION` | `spike` ipk/apk | OpenWrt SDK 或 feed | `SPIKE_VERSION` 等于 Core version；两个 `SPIKE_SHA256_*` 取自该 Release 的 `RELEASE-MANIFEST.json`，使用不带 `-mimalloc` 的 target |
| `luci-app-spike` | 随 `spike` 包 | 架构无关 ipk/apk | 同一 feed | `scripts/check.sh` 通过；Control API fixture 与该 Core commit 一致 |
| macOS 客户端 | `Resources/Info.plist` `CFBundleShortVersionString` | 签名 `Spike.app`、`build/Spike.dmg` | `make dmg`（设置 `CODE_SIGN_IDENTITY`） | `codesign --verify --deep --strict`；About 显示的 Core commit 与发布 tag 一致 |
| Windows 客户端 | workspace `Cargo.toml` version | `Spike-windows.zip`（三项 EXE、Wintun、安装器、许可证、`build-info.json`） | Windows 上 `scripts/build-release.ps1` | Wintun 来源与哈希独立核对；签名策略与许可证由维护者确认；真机验收记录 |
| `spike-deck` | `manifest.json` `version` | `dist/` 下扩展 zip | `make package` | 商店上架另需开发者账号与隐私政策 |

客户端各自维护 Control API 模型时，以 `crates/spike-control-types/control-types.schema.json` 为准；macOS 的 `ControlSchemaContractTests` 会按该 schema 检查解码。
