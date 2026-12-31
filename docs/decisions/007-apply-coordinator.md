# 007 在 Rust 中接管 OpenWrt 应用事务

状态：已评审，分阶段实施。兼容基线为 LuCI `6e0b6e0`，Core 基线为 `b4aa1f3`。

## 归属与切换

在 `crates/spike-apply` 新增独立 Linux CLI 二进制 `spike-apply`。入口负责参数、输出和退出码，`lease`、`operation`、`worker` 管理协调生命周期；`snapshot`、`configuration`、`profile`、`core_transition`、`subscription` 管理各自的数据和事务。仅链接协调器所需的轻量依赖，例如控制客户端及类型、文件/状态、tar、哈希、JSON 和 manifest 校验。render/check/doctor/capture 仍以子进程调用 `SPIKE_BINARY`（默认 `/usr/bin/spike`）。UCI、procd 和订阅下载继续经现有接口接入，Rust 统一决定动作、持锁和恢复。依赖图不得引入引擎、协议栈、smoltcp 或 DNS 实现。

渲染前由 `spike-apply profile-text <source> <private-copy>` 复用 `spike-profile` 的格式识别和 YAML 转换。该步骤只写 0600 临时副本，保留原始配置供编辑和兼容性诊断。init 只对转换后的 General 分区执行监听和 DNS 覆盖。

本地 RULE-SET 和 DOMAIN-SET 的源指纹沿用引擎的查找顺序，先查引用文件的同级目录，再查 Profile 根目录。解析到受管 Profile 和模块目录之外时，协调器只记录文件元数据，不打开外部文件。由于元数据无法证明嵌套依赖未变，运行中再次应用这类配置时至少执行一次重载。

OpenWrt 只在 `profiles/` 下解析草稿、候选、已生效文件和回滚副本。候选检查时将主文档和经过摘要核验的生成模块临时放在该目录，检查结束删除，正式发布才占用不可变模块槽。运行文件 `profiles/.spike-effective` 对 Profile 列表隐藏，快照成员名仍为 `active.effective.conf`。启动指纹包含运行路径，旧进程首次应用时重启。嵌套 include、本地模块和 YAML 文件型 provider 使用原目录内容，源指纹改变会触发重载。恢复沿用同一目录，不把外部文件内容归档进快照。

release tarball 同时包含 `spike` 与 `spike-apply`。LuCI 保留 rpcd、init、定时任务使用的 `/usr/libexec/spike-apply` 入口，由它 exec 唯一活动协调器 `spike-apply.active`。包安装先保留设备上已有的协调器，激活成功才替换该映像。有在途操作或待恢复日志时，旧映像继续服务以完成恢复。禁止按能力回退到另一套状态机，也禁止拆成多次调用 Rust 来做单个事务的分支判断。

激活前检查当前目录、旧 `/var/lib/spike/control` 下的三类恢复日志和 `/etc/spike/core/recovery`。发现未完成的事务，返回 4 并保留日志供原版本恢复。新回滚槽缺失时，优先导入 `/etc/spike/core/spike.rollback`，其次才是更早的 `/var/lib/spike/control/core/spike.rollback`。

迁移旧回滚槽时，在生命周期锁内先记录 `core/rollback-import.sha256` 并持久化副本。只有新协调器原子替换且父目录同步成功后，才删除旧槽和导入标记。失败重试时先比对标记与目标内容，只有仍属本次迁移的副本才随旧槽更新。独立创建或替换的目标保留原状。

**Core 可独立更新或回滚。** Core install/rollback 只以同目录 rename 替换 `/usr/bin/spike`，协调器仍可处理旧运行时和既有日志。协调器只随包升级：包 payload 先暂存，安装步骤在同一生命周期锁下排除运行中的事务和待恢复日志，再原子切换协调器。测试的 `SPIKE_BINARY` 只覆写引擎路径。worker 从已选定的协调器映像重新 exec，并继承同一个 lease。

旧 shell 的 `acquire_lock` 和 Rust 的 `Lease::acquire` 都对 `/run/spike/apply/lifecycle.lock` 的同一 inode 取排他 flock；`147c04c` 的激活测试验证外部持锁时替换被拒绝。

## 操作状态机

1. **受理。** 验证动作和参数，取得生命周期 lease，依次检查 Core、配置恢复门禁。原子发布 `queued/running` 及当前操作 ID，启动持有 lease 的分离 worker，才返回排队凭据。保留历史裁剪：当前记录加最多 19 条普通旧记录，有恢复引用的记录和遗留 `core-previous` 另外保留。Profile 待恢复在 worker 入口判定；待收尾的订阅先按已提交证据收尾。
2. **冻结、验证、决策。** 读取已应用基线，保留原 UCI、Profile 来源指纹、运行进程及控制 socket 的 generation/namespace 检查。普通 apply 对照启用、运行、启动指纹和有效内容，选择 `none/start/stop/reload/restart`；显式 restart 重启最后已应用的快照。热重载先取 preview，必要时转为 restart；启动必须等待本次启动对应的进程和控制客户端就绪。进度、诊断文件和错误消息沿用现有发布点。
3. **持久意图、变更、提交。** 先保留基线和写入归属明确的标记，再改 UCI、Profile、资源或二进制；运行时变更另有配置 `runtime-intent`。配置以发布 `active.snapshot` 为提交点，独立 Profile 和 Core 以各自已验证的 `committed` 为准。订阅快照提交后仍须完成缓存收尾。
4. **终态与清理。** 成功、恢复或回滚按老规则发布相应终态。错误和可处理信号都进入唯一的收尾路径：先按已验证的收尾/提交证明完成发布，再按所属领域处理未提交变更和恢复；没有证明时保留日志并报告失败或中断。先发布需要的终态或回执，再删除它依赖的恢复数据、清理敏感暂存并释放 lease。复合操作单独判定完成，配置已提交不等于订阅已完成。
5. **查询是只读投影。** 先读记录，检查 lease 是否仍属于该 ID；看见死 owner 时重读记录，防止漏掉刚发布的终态。保留 `project_operation_state` 优先级：死 owner 的匹配配置 `settled.json`，原有终态，活 worker 的进度，匹配快照提交，Profile 回执，订阅收尾回执，最后 Core 的 `committed/restored` 及 `interrupted/failed` 兜底。内部 worker 发布终态失败时返回失败；有匹配提交证据的操作仍可通过查询确认结果。查询不执行恢复或写终态。

| 动作 | 冻结输入、提交和恢复约束 |
| --- | --- |
| `apply` / `start` / `stop` / `restart` / `reload` | start/stop 保存启用值；校验失败时只回退本操作可证明的待提交增量。候选生成/校验、捕获和宿主预检、订阅计划同步及运行时就绪沿用现序。显式 restart 要求正在运行且有已应用快照，不应用未保存或新保存的草稿。 |
| `uci-apply` | 受理时保存 `uci.baseline` 指纹；`awaiting_uci` 等提交与确认，同一内容可直接成功。到期时仍有变更则应用；曾有变更又回到基线则报 LuCI 已回滚，无变更则报未完成。落盘的新 UCI 不能因为运行时应用失败而被无关旧值覆盖。 |
| `config-recover` | 验证原操作、目标路径、基线和当前已应用身份；按意图和已提交证明决定还原内容或仅完成记账。v2 保留已保存 UCI，必要时从冻结的已应用配置恢复旧运行态；保留 v1 的历史恢复规则。 |
| `profile-write` / `profile-delete` / `profile-recover` | 写入等待 rpcd 暂存，限制 2 MiB 并验证；活跃 Profile 写入与运行事务联动，非活跃单独提交。禁止删除正在使用的 Profile。恢复时按原内容是否存在、所属操作和是否变更运行时，恢复原文件/缺失及已应用运行态；只有确认结果之后才移除备份。 |
| `core-install VERSION` / `core-rollback` | 保留发布渠道、可信 manifest、校验和及可执行版本验证；用已应用配置预检，运行引擎与基线不符时拒绝更新。持久化旧二进制和停止前意图，完成停机后的宿主预检，再替换二进制并按原运行态确认就绪。常规回滚采用同一事务；已有日志时按证明完成或恢复，不能重复替换已提交的二进制。 |
| `subscription SECTION` / `subscription-rollback SECTION` | 下载器只准备候选和元数据；Profile 与提交快照绑定同一操作。快照已提交后只重放持久收尾，按节号、动作、ID 与内容摘要验证，更新旧版本、验证器及元数据。回滚校验旧配置并清除不再有效的 ETag/Last-Modified；失败保持仍可恢复的旧数据。 |
| `capture-recover` | 要求引擎已停且有有效配置。协调器以既有 cache、state 和 runtime 路径调用引擎的 owner-scoped capture recovery，将输出保存到操作目录的 `capture-recovery.json`。失败沿用恢复已应用文件和订阅计划的流程；该动作不启动引擎。 |

## 文件、锁与断电边界

记录仍使用当前文件名、编码、权限和验证方法。阶段 2–5 各自读旧格式，必要时以原子替换规范化；计划沿用当前写入格式。损坏或未知版本阻止对应写入并明确提示，保留原件。所有路径默认值及生产调用和测试依赖的 `SPIKE_*` 覆写保持兼容。

| 默认路径 | 兼容格式及用途 |
| --- | --- |
| `/run/spike/apply` | `lifecycle.lock` 文件 inode；`lock/{pid,operation_id,lease}` owner 元数据；`current` 一行 ID；`operations/<id>/state.json`、`started_at`、`detail.log`、`reload-preview.json`、诊断输出及下文交接文件。保留现有 `profile-outcome.json` 和 `subscription-finalization.json` 投影证明；操作目录 0700，私有记录 0600。 |
| `/etc/spike/control/active.snapshot` | tar，成员唯一且仅允许普通文件。必要成员 `active.uci`、`active.fingerprint`、`active.source.fingerprint`；可选 `active.effective.conf`、`active.client-policy.sgmodule`、`active.operation.json`、`active.subscription.{json,previous.conf,etag,last_modified,upload,download,total,expire}`。只读一次固定归档内容，在空且非链接的目标中解包，校验客户端策略配对。归档缺失才读旧平铺文件和既有配对兼容路径；归档存在但损坏则失败。 |
| `/etc/spike/control/configuration-recovery` | 读 v1/v2、写 v2。文本 `version,operation-id,action,started-at,was-running,profile-root,config-path,active-identity,baseline-identity`；`baseline/active.*` 保存恢复内容。按所有者写 `mutation-intent`、`runtime-intent`，`settled.json` 保存原操作或恢复操作的已验证终态。 |
| `/etc/spike/control/profile-recovery` | 保留旧版本读兼容，写 v2。文本 `version,operation-id,profile-name,profile-root,had-profile,runtime,was-running`；按需保存 `previous.conf`、`candidate.uci`；使用 `mutation-intent,committed,restored`。清理前将可查询的终态投影写回操作目录。 |
| `/etc/spike/control/core` | `spike.rollback`、`recovery/{previous,had-binary,was-running,operation-id,worker-pid,mutation-intent,committed,restored}`，保留以上标记的原所有者与恢复操作 ID 规则。已发布标记必须与完整恢复日志及对应操作匹配。 Rust 日志另外保存旧二进制摘要，以及更换回滚槽所需的 `had-rollback`、`rollback-intent` 和已有槽的 `rollback-previous` 及其摘要。回滚槽提交前中断时恢复原槽；旧日志无这些字段仍可接管。 |
| `/etc/spike`、`/etc/config/spike`、`/etc/spike/cache`、`/var/lib/spike`、`/run/spike` | 保留有效配置、Profile、订阅缓存及元数据、资源缓存、引擎工作状态与运行连接分工。订阅缓存继续沿用现有逐节目录及 `previous.conf`、`last_*`、validators、摘要和提交标记。私有凭据不进入操作状态 JSON。 |

订阅提交的 `active.subscription.json` 含 `operation_id,section,timestamp,size_bytes,sha256,result,rotate_previous`。旧回滚归档可缺最后两项，默认 `rolled_back/1`。快照内 `active.operation.json` 的 ID 和动作必须匹配，节号对应的 `/var/lib/spike/subscriptions/<section>/{update_operation_id,rollback_operation_id}` 需匹配才可投影为完整成功。持锁 worker 先确认快照持久化，再原子替换所需缓存文件，最后写完成标记。同一动作、同一节的重试只补完未完成的收尾。tmpfs 丢失后可以从快照重建这次提交的收尾状态，任意更早的订阅缓存没有持久性承诺。

订阅下载使用冻结的 UCI，下载器只写操作目录。Rust worker 在替换 Profile 前保留 preimage，并把待发布的订阅数据与应用配置写进同一个快照。提交后的缓存错误留待收尾；恢复该类错误时保留已发布的 Profile 和运行态。缓存收尾完成后为原操作写入持久结果回执，原先的 `finalize_failed` 由只读查询按回执投影为成功。后续快照换代不会丢失此结果。

**lease 和子进程。** 沿用 `flock(LOCK_EX | LOCK_NB)` 和 FD 3 交接语义。校验已有文件与打开描述符指向同一普通 inode，拒绝链接或非预期类型。永不 unlink `lifecycle.lock`；仅在持有 lease 且 ID 匹配时清理 owner 目录。保留对未写 `lease` 的仍在运行的旧 PID owner 及旧交接的识别。submit 持锁创建记录，worker 核验传入 FD 和 ID 后接管，原子更新 pid；父进程只关闭自己的副本，绝不主动解锁共享描述。有限生命周期的写入 helper 由单独的协调器进程等待并持有 close-on-exec lease，避免 worker 被杀后新的操作与孤儿变更并发。init、UCI 和写 API helper 执行时均不携带该描述符，引擎和其他长驻后代也不会继承。保留原发布锁、客户端策略写锁/读 lease 和 runtime-context 锁的顺序，不持有会被 init 同路径再次获取的锁调用 init。FD 1000 是 init 的 procd 锁，启动恢复前继续关闭。INT/TERM/HUP 走受控收尾（保留退出码 130/143/129），KILL 和断电靠持久证据。

**提交顺序。** 同目录私有暂存、写完、验证、rename。关键路径上先同步恢复数据和目录，再同步意图，然后允许变更；提交内容与归属标记同步后才对外承诺持久成功，清理后同步父目录。既有全局 `sync` 边界保留：快照发布之后、Core 新二进制 rename 之前、Core 回滚副本和二进制就绪且清除日志之前。同步错误不能被当作持久成功；如果 rename 已发生，保留可验证证据，下一次由证明决定收尾，不能凭一次 I/O 错误撤回已提交结果。扫描和轮询不做 flash 写入。暂存目录和备份留在需要 rename 或断电恢复的文件系统；`/var`、`/tmp` 及 `/run` 不能作为恢复凭据。

| 中断位置 | 重启或下一次持锁操作 |
| --- | --- |
| 受理、等待输入、验证，尚无持久意图 | 只读视图显示可证实的终态或 `interrupted/failed`；无归属的半成品在持锁后按原清理规则移除，不触碰现用内容。 |
| 日志及意图已发布，变更部分完成 | 验证日志和当前身份，按 Core 优先、配置其次、Profile worker 门禁的原规则恢复；保留不能验证的日志。外部 mutator 还持锁时返回 busy。 |
| 变更已提交，终态发布或后续步骤未完成 | 使用匹配归属的提交证明，重试状态发布或幂等收尾；订阅不得再次下载或应用，Core 不得再次切换。 |
| 回滚本身中断，或公开状态无法写入 | 复查内容与所属标记，从已完成的步骤继续；不能确认时保留恢复材料并返回明确错误。断电后原 `/run` 历史已不存在，持久日志用于后续恢复，不能伪造原队列记录。 |

## 入口契约清单

### `spike/files/spike-apply`

以脚本末尾分派及各处理函数为基准。CLI 自己处理兼容参数和错误，避免通用参数解析错误替代旧 JSON。stdout 上机器可读结果只写一份，worker 诊断单独写入日志。保留未列在下表但现有测试依赖的合法参数、文本、数值及返回规则。

| 入口 | 输入与输出 |
| --- | --- |
| `submit [action] [arg]` | 空动作为 apply，动作和参数见上表。接受 rc 0，`{ok:true,operation_id,phase:"queued"}`，ID 仍为 epoch-PID；坏参数或受理 I/O 故障 rc 2；忙 rc 3，`ok:false,busy:true,operation_id,error`；Core/配置待恢复 rc 4，`ok:false,recovery_required:true,error`。 |
| `status [id]` | 无 ID 读 `current`；空或不合语法的 ID 是 `ok:true,phase:"idle",result:"idle"`；合法但找不到 rc 4，坏记录 rc 1。记录本身字段 `operation_id,action,phase,result,message,action_taken,started_at,updated_at`，保持 JSON 类型和用户提示。 |
| `history [N]` | 默认 20，以目录 ID 倒序；保留数字判定、1 到 50 边界和超长输入的老 shell 行为，先用 fixture 固化；`{ok:true,operations,limit}`，坏参数 rc 2，坏记录 rc 1。 |
| `confirm <id>` | 只给当前登记且已出状态的 `uci-apply` 写 `uci.confirmed`；成功 `{ok:true,operation_id}`，坏 ID rc 2，非当前或动作不接受 rc 4。 |
| `snapshot-read <directory>` / `source-fingerprint` | 前者向空私有目录写旧格式快照成员，用退出码报告；后者 stdout 输出同一来源指纹，保持按 Profile、include、模块与输入路径的原算式及文件故障语义。 |
| `client-policy-version` / `client-policy-publish <module> <dir> [version]` / `client-policy-activate <conf> <module>` | 版本输出 `0` 或 `1`；发布默认版本 0，stdout 返回 digest；激活按照原发布锁切换有效 profile 和生成的 client-policy 模块，保留配对、lease 与回收规则。后两者参数不符 rc 2。 |
| `preflight` | 检测 busy 返回 rc 3；用临时候选依次 render、check、capture、doctor，输出 `ok,failed_step,check,capture,doctor`（包括原 null 和无捕获默认值），失败 rc 1。 |
| `_run <id> <action> [arg]` | 内部入口，需匹配已登记 owner 及继承的 lease 或精确的旧交接条件；不能脱离操作记录直接执行。未知子命令保留 stderr 用法与 rc 2。 |

进度词汇沿用脚本 `write_state` 调用点：`queued, awaiting_input, awaiting_uci, validating, syncing_subscriptions, checking_capture, checking_host, stopping, stopping_for_preflight, restarting, waiting_ready, previewing_reload, reloading, committing, downloading, finishing, downloading_metadata, downloading_manifest, downloading_core, verifying_core, validating_core, recovering, recovering_capture, rolling_back`。终态保留 `committed, failed, interrupted, rolled_back, rollback_failed, recovery_failed, finalize_failed` 及无操作时的 `idle`。result 为 `running/succeeded/failed/idle`，action_taken 为 `none/start/stop/reload/restart/recover`。就绪超时缺省 120、只接受最多三位并限定 10–600；UCI 先用原规则将 rollback 和 holdoff 分别处理为三位内数值（或默认 90/4），再加 15、限定 30–300（越界为 120）。超大原值在数值运算前处理；用旧 ash fixture 验证前导零、溢出、缺失、无效和阈值表现。

发布适配器保留 `SPIKE_CTL` / `SPIKE_API` / `SPIKE_INIT` / `SPIKE_BINARY` 的路径注入，以及 `SPIKE_CACHE` / `SPIKE_RUNTIME` / `SPIKE_CONFIG` / `SPIKE_ETC` / `SPIKE_STATE_ROOT` / `SPIKE_STATE` / `SPIKE_RUN` / `SPIKE_PROC` 的目录或文件覆写。reload preview 和 apply 的控制请求必须绑定同一套 runtime context，进程替换后拒绝向新引擎继续提交。

### `luci-app-spike/root/usr/share/rpcd/ucode/luci.spike`

| 调用处 | 依赖 |
| --- | --- |
| `submit_apply`；start/stop、`apply_submit`、Core install/rollback、capture recovery、订阅和 Profile RPC（基线 602、815–837、918、980–986、1643–1734） | 受理时 ID/phase；失败时 busy、recovery_required、error 及转发的 exit_code。保留动作白名单、版本和文件名校验以及当前提示文本。 |
| `apply_reserve` / `apply_confirm`（837–850） | 预留 `uci-apply` 后由 LuCI 完成 UCI 提交，再通知同一 ID。 |
| 状态、历史、诊断（647、861–883、908） | 读取操作状态；以同一 ID 的 `reload-preview.json` 补充 UI；历史保持同一结构；预检返回分步 JSON。 |
| 配置 diff/漂移（665、733） | `snapshot-read` 拿到应用基线，`source-fingerprint` 比较当前来源。 |
| Profile 写入（1643–1668） | RPC 受理成功后写该 ID 的 `input.conf`，再写 `input.ready`；出错写 `input.error`。保持交接次序与 worker 等待，确保没有 ready 的半份内容不会发布。 |

### `spike/files/spike.init` 及定时任务

| 调用处 | 依赖 |
| --- | --- |
| 已应用配置读取（103）、客户端策略发布及激活（142、360–366、410、529） | 保留 `SPIKE_STATE`、`SPIKE_ETC` 覆写，路径参数、版本/digest stdout、失败退出码及有效配置来源。 |
| `defer_to_core_recovery` / `start_service`（452–471） | 日志存在时，普通启动不运行未提交二进制；关闭 FD 1000 并带 `SPIKE_CORE_RECOVERY_START=1` 提交 `core-rollback`。保留 accepted/busy/错误处理，worker 自己启动候选时使用 `SPIKE_CORE_TRANSITION` 防递归。 |
| `reload_service` 及手动 reload 入口（706–712） | 分别提交 `apply`、`reload`。保持 init shell 的 procd 和 UCI 接口；worker 给验证、冻结配置启动和订阅计划同步传递同一候选参数。 |
| `scripts/update-subscription.sh`（270–271） | cron 和手动入口仍通过 `submit subscription SECTION`；协调器使用 managed 约定拿暂存输出，下载器不再次提交或自行进入发布路径。 |

## 后果

订阅快照发布后若缓存收尾持续失败，后续普通操作会在执行前报错，包括 `stop`。旧 shell worker 在分派 `stop` 前也先执行 `finalize_active_subscription`，失败时直接返回。释放存储空间或修复缓存写入后，协调器会重试尚未完成的收尾，再处理新操作。

## 测试过渡及阶段验收

- **阶段 2，锁与进度。** 用临时目录、测试时钟和替身 helper 运行 `test-apply-history.sh`、`test-apply-timeouts.sh` 及 lease/operation 测试。覆盖未交接、父进程退出、worker 被杀但 helper 仍持 lease、两次提交竞争、残留旧 PID 和死 owner 投影。执行测试可通过既有 `SPIKE_APPLY` 覆写或配对的测试包装器指向 Rust；保持 rpcd 和脚本的协议断言。
- **阶段 3，配置和 Profile。** 沿用候选配置、客户端策略事务、配置恢复、Profile 恢复、来源指纹、持久状态测试。用旧 shell fixture 验证 v1/v2 日志、归档与旧平铺基线。对暂存/intent/rename/settlement 每个边界注入失败，校验配置已保存且运行失败的两种状态独立、回执重放幂等、失配不覆盖。
- **阶段 4，Core。** 用 `test-core-recovery.sh`、`test-init-recovery.sh` 覆盖二进制替换、恢复旧可执行、状态写失败、服务原来运行和原来停止。加入不含 `apply` 的旧运行时替身，验证替换后 kill、清空 `/run` 模拟断电后协调器和 boot 仍能恢复。报告 aarch64 musl release 的 `spike-apply` 实测体积（目标几 MB 以内），用 `cargo tree -p spike-apply --target aarch64-unknown-linux-musl` 核验依赖图未引入运行时及协议栈；验证发布包和事务峰值空间。
- **阶段 5，整合。** 订阅提交、下载/更新、capture、init、前端 `.mjs` 和 `sh scripts/check.sh` 全通。下载使用本地 fixture。逐项核对 check.sh 及仓库中的专项测试，补跑未被脚本收录者。Core 按 AGENTS 验证 fmt、clippy 和相关测试；在生产切换前验证 `cargo zigbuild --target aarch64-unknown-linux-musl`，并在 Linux 验证子进程和 filesystem 行为。目标设备测试由维护者执行。
- **保留故障注入。** 执行测试以命令路径及临时根目录替身拦截 UCI、init、网络、控制客户端及捕获，保留现有义务。内部状态通过 Rust 测试专用 hook 或 fixture 进程注入对应步骤，不在生产 CLI 提供开关。现有测试若直接 source shell 函数、读取 shell 源码断言实现细节（例如 `test_runtime_context.py`、`test_runtime_api.py`、`test_client_policy_transaction.py`），才改为 Rust 进程契约或 Rust 单元检查；单独测试提交说明原因，保留相同输入、注入轮次与原失败期待。断电模拟验证缺失 tmpfs 下的恢复协议，物理落盘保证仍由目标环境验证。

各阶段单独评审后开始下一阶段。
