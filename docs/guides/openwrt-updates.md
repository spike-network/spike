# OpenWrt 在线更新

通过设备上已激活的 `spike-apply` 执行。检查不会安装软件。与配置、服务操作共用生命周期锁，返回的 `operation_id` 可用来查询进度。

```sh
spike-apply submit check-updates
spike-apply status
spike-apply update-status
```

`update-status` 只读本机，分别返回 `core`、`luci` 和 `apply`。每项包含通道、已安装和最新版本、是否有更新、最近检查时间（Unix 秒）、发布时间、纯文本发布说明（最多 1024 字符）、检查是否失败及回滚状态。Core 和协调器共享一次发布列表查询，分别按所选渠道判断可用更新。单仓库失败保留另一仓库的结果。检查缓存仅在本次开机有效，换通道会隐藏旧结果。

在 UCI 的 `spike.main` 分别设置 `core_release_channel`、`luci_release_channel` 和 `apply_release_channel`。支持以下选项。

- `stable` 为默认值，只接受正式版。
- `beta` 接受正式版与预发布版，排除开发构建和带构建元数据的版本。按语义版本比较，如 beta.10 晚于 beta.9。
- `dev` 只接受形如 `0.1.0-20261231195930-3dc506c7` 的开发构建。先比较主、次、补丁号，再按 UTC+8 构建时间比较，兼容分钟精度。相同时间不按哈希排序。同一基础版本从其他通道切到开发版时允许选装。
- `manual` 不查新，只接受手动指定版本。

## Core 下载、预检与安装

先运行 `spike-apply submit core-prepare 0.1.0`。成功的操作状态为 `prepared`，候选留在私有运行目录，每个组件只保留一个，重新启动设备会丢失。预检验证可执行文件版本、管理 API v1 兼容性和必要特性、配置和启动计划。开发版还会核对标签、清单的提交号和引擎报告的提交号。在此阶段不停止当前服务。

确认后运行 `spike-apply submit core-install prepared:0.1.0`。安装会重新比对通道、版本、候选摘要，按当前已应用快照重新执行配置预检。丢失或被改动的候选不能触发另一次下载。需要独占监听端口的主机检查仍在停止旧进程后执行。替换、重启和就绪检查沿用 Core 恢复日志，失败恢复旧引擎。可用 `spike-apply submit core-rollback` 恢复上一个版本。旧脚本仍可用 `core-install 0.1.0` 一步下载、预检并安装。

更新保持当前引擎的[内存分配器](release.md#选择内存分配器)。已安装的引擎在 `spike api-info` 中报告 `"allocator": "mimalloc"` 时，检查和下载只使用 mimalloc 版归档，没有该归档的版本不会列为可用更新。其余情况使用默认版，包括首次安装和不报告分配器的旧引擎。更换分配器需要手动替换一次引擎，此后的更新沿用新的选择。早于此功能的 `spike-apply` 只认识默认版，应先更新协调器再换用 mimalloc 版。

查询两个仓库的 GitHub Releases，跳过草稿、标记冲突、缺少清单或目标资产的条目。单仓库查询上限为 10 页，每页 50 条、4 MiB。达到上限且仍无法确认末页时报告失败。下载时重新取指定标签的元数据，只接受所属仓库的 GitHub 资产 API 地址和匹配的清单、目标、文件名及 SHA-256。信任边界是发布仓库及 HTTPS，校验和不提供独立的发布者签名。

`core_download_source` 对三者生效。默认 `auto` 优先使用运行中服务的 Mixed 代理。每次请求都核对引擎可执行文件、启动代次、监听地址及套接字归属，仅向对应回环地址提供代理认证。通配监听使用同地址族的回环地址。

仅监听 LAN、归属无法确认、传输中断或代理在建立 CONNECT 隧道时返回 502、503、504 时，尝试一次直连。代理拒绝访问、源站 HTTP 错误、证书、元数据解析和完整性校验失败不会触发直连重试。显式 `direct`、`spike`、`ghfast` 保留各自的直连、仅代理、公共镜像行为。镜像只加速归档，禁止与 GitHub 令牌共用。

下载归档时，如果连接中断，或传输速度连续 30 秒低于剩余时间所需的平均速度（最低 1 KiB/s），协调器会在同一任务内尝试断点续传。从代理切换到直连时会重新下载。

- 直连 GitHub 时，如果归档大小已知且还剩至少 4 MiB，协调器会将未下载的部分分成 4 段并行续传。每段最多请求 4 次，只接受 HTTP 206 部分响应。
- 其余情况使用单连接，最多续传 4 次。普通下载成功时不会发起分段请求。

续传必须有新增数据，所有分段共享原下载路径的 600 秒时限。只有完整文件通过大小检查和 SHA-256 核验后，才会解包预检。

Core 和协调器的版本及接口探测每条命令限时 10 秒。版本文本最多 1024 字节，JSON 输出最多 64 KiB。候选程序探测超时、输出超限或操作被取消时，预检失败，当前程序保持不变。

## spike-apply 协调器更新

旧设备需先安装一次带此功能的 OpenWrt `spike` 包和对应 LuCI。通过 `/usr/libexec/spike-apply coordinator-info` 可查协调器版本、目标架构和协议版本。以下命令按需单独执行，安装前先等待预检成功。

```sh
/usr/libexec/spike-apply submit apply-prepare 0.1.0
/usr/libexec/spike-apply submit apply-install prepared:0.1.0
/usr/libexec/spike-apply submit apply-rollback
```

预检只提取同架构 Core 归档中的 `spike-apply`，核对实际版本、协调器协议 v1、架构和只读更新接口。更早的发布缺少这些接口时拒绝激活。确认安装无需再下载。存在待恢复的事务时先恢复。安装在生命周期锁内完成，先验证与目标同目录的副本，再持久化原文件，最后原子替换 `/usr/libexec/spike-apply.active`。回滚副本按替换后的文件摘要保存在 `/etc/spike/control/apply/` 中，切换前后各自对应一份备份，成功后清理上一份。当前工作进程继续执行到操作结束。Core、LuCI、启动入口和包管理器记录保持不变。涉及启动脚本或系统依赖的变更仍需升级系统包。

若协调器在替换程序后、写回任务结果前中断，状态查询会根据当前程序摘要和切换记录还原结果。下一次切换或软件包激活会先补写仍在历史记录中的结果。目录同步成功前保留两代回退文件。再次预检、安装或回退时会清理中断留下的协调器临时程序。

## LuCI 界面更新

已有完整的 OpenWrt 软件包安装后，运行 `spike-apply submit luci-prepare 0.1.0`。只读取 `spike-network/luci-app-spike` 发布清单的 `luci-all` 归档。预检限制解压大小和文件数量，只接受指定的前端资源、菜单、ACL、rpcd 模块、翻译、版本文件和 ucitrack 注册。检查版本、JSON、ucode 编译以及目标路径。拒绝链接、重复路径和其他系统文件。

操作成功后可运行 `spike-apply submit luci-install prepared:0.1.0`。安装再次校验，先在 `/etc/spike/control/luci/recovery` 持久化原文件，再逐文件替换。清理 LuCI 缓存后重启 rpcd 并检查 `luci.spike` 响应，成功后保留一份回滚副本。rpcd 重启期间管理页面可能需要刷新或重新登录，代理服务保持运行。

失败时自动恢复。如果更新中断或恢复未完成，运行 `/usr/libexec/spike-apply submit luci-rollback` 可优先恢复未完成事务。没有未完成事务时此命令恢复上一个界面版本。此路径不变更包管理器数据库、服务脚本或协调器，依赖变更仍需更新系统包。
