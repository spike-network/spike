# OpenWrt 在线更新

通过设备上已激活的 `spike-apply` 执行。检查不会安装软件。与配置、服务操作共用生命周期锁，返回的 `operation_id` 可用来查询进度。

```sh
spike-apply submit check-updates
spike-apply status
spike-apply update-status
```

`update-status` 只读本机，分别返回 `core` 和 `luci`。每项包含通道、已安装和最新版本、是否有更新、最近检查时间（Unix 秒）、发布时间、纯文本发布说明（最多 1024 字符）、检查是否失败及回滚状态。两者独立查询，单边失败保留另一方的结果。检查缓存仅在本次开机有效，换通道会隐藏旧结果。

在 UCI 的 `spike.main` 分别设置 `core_release_channel` 和 `luci_release_channel`。支持以下选项。

- `stable` 为默认值，只接受正式版。
- `beta` 接受正式版与预发布版，排除开发构建和带构建元数据的版本。按语义版本比较，如 beta.10 晚于 beta.9。
- `dev` 只接受形如 `0.1.0-20261231195930-3dc506c7` 的开发构建。先比较主、次、补丁号，再按 UTC+8 构建时间比较，兼容分钟精度。相同时间不按哈希排序。同一基础版本从其他通道切到开发版时允许选装。
- `manual` 不查新，只接受手动指定版本。

## Core 下载、预检与安装

先运行 `spike-apply submit core-prepare 0.1.0`。成功的操作状态为 `prepared`，候选留在私有运行目录，每个组件只保留一个，重新启动设备会丢失。预检验证可执行文件版本、管理 API 特性、配置和启动计划。在此阶段不停止当前服务。

确认后运行 `spike-apply submit core-install prepared:0.1.0`。安装会重新比对通道、版本、候选摘要，按当前已应用快照重新执行配置预检。丢失或被改动的候选不能触发另一次下载。需要独占监听端口的主机检查仍在停止旧进程后执行。替换、重启和就绪检查沿用 Core 恢复日志，失败恢复旧引擎。可用 `spike-apply submit core-rollback` 恢复上一个版本。旧脚本仍可用 `core-install 0.1.0` 一步下载、预检并安装。

查询两个仓库的 GitHub Releases，跳过草稿、标记冲突、缺少清单或目标资产的条目。单仓库查询上限为 10 页，每页 50 条、4 MiB。达到上限且仍无法确认末页时报告失败。下载时重新取指定标签的元数据，只接受所属仓库的 GitHub 资产 API 地址和匹配的清单、目标、文件名及 SHA-256。信任边界是发布仓库及 HTTPS，校验和不提供独立的发布者签名。

`core_download_source` 对两者生效。默认 `auto` 从运行中服务的已应用配置读取 Mixed 端口和认证，优先经回环代理请求，无法使用代理或传输中断时尝试一次直连。证书、HTTP 拒绝、元数据解析和完整性校验失败不会触发直连重试。显式 `direct`、`spike`、`ghfast` 保留各自的直连、仅代理、公共镜像行为。镜像只加速归档，禁止与 GitHub 令牌共用。
