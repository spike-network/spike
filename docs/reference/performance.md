# 性能基线

性能数字只用于发现回归，不承诺跨硬件可比。发布路径使用 `opt-level="s"`，因此路由基线也必须在 `--release` 下运行，不能拿默认 test profile 或本地额外 CPU flag 的结果替代。

日常需要接近发布优化、但不要求产物完全一致时，使用 `cargo build --profile fast-release`。该 profile 继承 release 的 `opt-level="s"`、strip 和 panic 策略，只把 fat LTO/单 codegen unit 改为 thin LTO/16 codegen units，以缩短本地构建反馈时间。正式 Linux 归档、容器验证和下述性能门禁仍使用 `--release`；`fast-release` 的结果不能替代发布资格或基线数据。

## 回归门禁

手工触发的 `performance.yml` 会在同一台 GitHub 托管的 Ubuntu 虚拟机上、同一个任务内依次运行指定 base ref 和当前提交。两轮使用相同 Rust toolchain、release profile、benchmark fixture 和 Criterion target 目录，避免把不同硬件的差异误判为回归。

阈值位于 `performance/criterion-policy.json`。旧版没有的新用例只采样，缺少必需 benchmark group 的对比数据时门禁仍失败。只有 Criterion 95% 置信区间下界仍超过该 group 阈值时才判定性能回归。workflow artifact 会保存 JSON 报告和原始 change estimates。普通 CI 继续运行 release-only router 复杂度 guardrail，不运行噪声较大的微基准。

## 大规则集路由

`router_performance` 生成 1k、10k、100k 三档内联 RULE-SET，等比例混合 `DOMAIN`、`DOMAIN-SUFFIX`、IPv4 `IP-CIDR` 和 IPv6 `IP-CIDR6`，外加有序的元数据规则与 `FINAL`。每档在独立子进程中记录：

- Profile 展开与 matcher 构建时间；
- 输入文本大小与进程 resident bytes；
- 尾部 domain 命中、尾部 CIDR 命中、miss-to-FINAL 和 DNS 失败后选路的 requests/s、p50、p99。

运行完整基线：

```bash
cargo test --package spike-core --locked --release --features bench-internals \
  --test router_performance -- --ignored --exact \
  router_performance_baseline --nocapture
```

CI 使用非常宽松的上限，只拦截失控的复杂度、内存膨胀或近似挂死，不把共享 runner 的抖动当成性能退化。需要比较优化前后差异时，在同一台空闲机器上使用 Criterion：

```bash
cargo bench --features bench-internals -- router_gateway_rules
```

Criterion 的 `router_gateway_rules` 同样覆盖三档规模和四种匹配路径。任何索引优化都必须先通过路由语义测试，再在相同编译配置、硬件和 fixture 上比较；不能以改变首条命中、逻辑规则或 DNS resolve 顺序换取数字。

Router 在构建 snapshot 时为普通 `DOMAIN`/`DOMAIN-SUFFIX` 与 `IP-CIDR`/`IP-CIDR6` 建立索引，并把最早的 domain、CIDR 和非索引候选按原始 rule index 合并。需要 DNS 的 CIDR 仍在其声明位置才触发解析；解析前跳过的 `no-resolve` 规则不会在得到地址后倒序生效。逻辑规则、GEOIP/IP-ASN、metadata matcher 与 FINAL 保留在有序候选列表，因此首条命中语义不变。构建时间、输入大小和 RSS 由上述基线持续报告。

### DNS 失败后的选路

加载规则时记下最后一条顶层 `FINAL` 的位置，仅当它带有 `dns-failed` 时用于处理解析失败。
没有可用规则时直接返回原有的默认决策。被覆盖的 `FINAL` 和子规则列表内的 `FINAL` 都不会被选中。

`router_gateway_rules/dns_failure` 和上面的 release 测试使用同一份混合规则。测试将本可命中
域名规则的请求标记为解析失败，检查它是否仍按默认策略处理。计时从已知 DNS 失败开始，
不包含 DNS 查询或超时等待。

在 Apple M5 Max、aarch64 macOS、Rust 1.100.1 上，用 `1e71b1c` 加相同用例作为基线。
交替运行 release 测试五轮，各列取五轮中位数，箭头指向包含下述常规路由优化的版本。单次计时分辨率约 42 ns，
接近这个量级时更适合看整批吞吐量。10 万条这一档每轮 64 个样本，P99 等于当轮最大值。

| 混合规则数 | P50（ns） | P99（ns） | 每秒选路次数（含计时开销） |
|---:|---:|---:|---:|
| 1,000 | 333 → 83 | 458 → 125 | 2,731,620 → 10,984,001 |
| 10,000 | 5,333 → 83 | 5,833 → 84 | 186,516 → 11,241,007 |
| 100,000 | 78,709 → 42 | 105,625 → 84 | 12,228 → 13,358,380 |

构建匹配器时直接接收已解析规则的类型、原文和匹配值，省去临时字符串复制。同轮 10 万条
规则的构建耗时中位数为 126 → 122 ms，子进程峰值 RSS 为 86.45 → 82.25 MiB。

### 通配域名和本地解析

`[Host]` 和普通 `DOMAIN-WILDCARD` 的完整域名按名称查找，`*.example.test` 按逆序域名标签查找。
后者只匹配子域，`DOMAIN-SUFFIX` 也匹配域名本身。索引返回最早的声明位置，排在它前面的复杂
通配符仍按顺序检查。所有直接匹配都落空后，才为显式 `server:` 映射查找最长父域。
预匹配、扩展匹配和带条件的路由规则保留各自的执行路径。没有引用规则集的 `[Host]`
直接复用已建索引，跳过资源内容复制和重新展开。

```bash
cargo bench --locked --features bench-internals --bench hotpath -- \
  '^wildcard_routing/' --warm-up-time 0.3 --measurement-time 1 --sample-size 30 --nresamples 5000 --noplot
```

每档有等量的 `[Host]` 条目和通配路由规则。前者一半精确、一半子域，后者均为不同的
`*.zone-N.example.test`。前两项通过 `must_real_ip` 判断静态映射，第三项通过 `match_detail`
命中末尾规则。第四项通过 `match_detail_async` 跳过未命中的通配规则，解析末尾的本地映射，
再命中 `IP-CIDR`。计时排除配置构建，不含上游 DNS、建连和数据传输。

Apple M5 Max、aarch64 macOS、Rust 1.100.1、项目 bench 配置。基线为 `424a23c` 加同一套
测量代码。新旧二进制交替各跑三轮，取 Criterion 每轮耗时估计的中位数。表内为每次调用的
纳秒数，箭头左侧为基线，右侧为使用索引的结果。

| 每类条目数 | 本地映射尾部命中 | 本地映射未命中 | 通配规则尾部命中 | 本地解析和选路 |
|---:|---:|---:|---:|---:|
| 8 | 128 → 90 | 118 → 86 | 246 → 108 | 848 → 559 |
| 1,000 | 12,276 → 91 | 10,010 → 81 | 24,134 → 110 | 60,432 → 568 |
| 10,000 | 133,059 → 89 | 116,055 → 83 | 301,625 → 109 | 756,798 → 576 |

同轮对照的 10,000 条 `router_gateway_rules` 混合规则中，域名命中为 124 → 121 ns，
CIDR 命中为 270 → 271 ns，落入 FINAL 为 206 → 210 ns。复杂通配符仍可能逐条检查，
不能将表中的倍数外推到任意配置或网络吞吐量。

### 常规路由对照

编译规则时一并检查脚本和进程信息需求，包含逻辑条件和子规则的入口条件。
没有脚本规则时，匹配不用读取脚本运行时。临时规则为空时只借用快照，
出站模式和动态路由只在决定接管时复制地址引用。IP 字面量直接构造单地址结果，
仍服从普通 IPv6 设置。多地址解析继续使用原有的地址族交错、去重和策略过滤。

在上面同一台机器上，用相同的 Criterion 参数对比 `424a23c` 加测量代码与全部优化后的版本。
共四轮，每轮交换新旧版的先后顺序。下表为每次调用耗时估计的四轮中位数，单位为 ns。
前三列使用 `router_gateway_rules` 的混合规则，最后一列使用 `wildcard_routing/route_with_dns`
的本地解析场景，两者的条目构成不同。

| 规模 | 域名命中 | CIDR 命中 | 落入 FINAL | 本地解析和选路 |
|---:|---:|---:|---:|---:|
| 8 | — | — | — | 855 → 569 |
| 1,000 | 123.3 → 123.7 | 274.0 → 261.1 | 209.6 → 195.6 | 60,557 → 578 |
| 10,000 | 125.6 → 122.6 | 277.5 → 255.4 | 207.0 → 193.8 | 755,420 → 584 |
| 100,000 | 126.5 → 125.7 | 283.1 → 255.6 | 208.9 → 194.9 | — |

同轮 `router_domains` 的 10,000 条精确域名命中耗时从 83.8 降至 78.7 ns，
未命中从 72.1 降至 64.3 ns。普通域名混合命中的差异很小，不能据此断定有稳定提速。

### 大量内联规则的驻留内存

2026-11-16，macOS / Apple M5 Max，release，计数分配器统计存活堆字节。样本为 140,000 条
内联 `DOMAIN-SUFFIX,mock-N.example.test,DIRECT` 加 `FINAL`，只解析 profile 并构建 Router。

| 部分 | 之前 | 之后 |
| --- | ---: | ---: |
| 解析后的 profile | 53,868 KiB | 34,783 KiB |
| Router 合计 | 161,986 KiB | 84,996 KiB |
| 其中 `[Rule]` 声明 | 67,930 KiB | 15,750 KiB |
| 其中编译规则数组 | 53,248 KiB | 28,437 KiB |

profile 各 section 的条目和 profile section 列表在解析结束时释放增长余量；编译规则数组
与展开记录原地 collect 后会沿用较大的源分配，现在构建完成即收缩。诊断用的 `[Rule]` 声明
只保留原始行，按需重新解析出类型、值和策略，同一文件路径与模块名在声明间共享。规则命中、
声明命中汇总和规则来源的输出不变。

## 双栈路由与策略查找

Criterion 另外覆盖两类容易被单地址规则基线遗漏的路径：

- `router_address_compatibility`：同一域名返回 2/8 个地址时，验证候选地址过滤不会退化为重复扫描全部规则，并记录 address-dependent rule 数量带来的放大；
- `policy_lookup`：大小写不一致且命中表尾的 policy 查找，用于约束 case-folded lookup 的复杂度；
- `smart_priority`：Smart 组按成员顺序执行多个 priority regex 的成本，用于判断是否值得引入预计算映射。

这些 benchmark 分别隔离路由、名字索引和 regex 求值，不把 profile 构建时间计入测量。它们只用于同机前后比较，不能作为跨硬件延迟承诺。

新 benchmark group 首次进入主分支前在 policy 中标记为 `required: false`，因为旧 base ref 不会生成对应 Criterion baseline；一旦 base ref 已包含该 group，有比较证据时阈值仍照常执行。后续提交再将其切换为 required，避免首次引入时产生虚假的 missing-group 失败。

## 自动组首选查询

仅查询 URL-test 首选成员时使用线性扫描，不分配完整候选列表、不排序；真正拨号仍生成完整的重试顺序。
两条路径共享健康分层，并保留配置顺序的并列优先级、当前 winner 的 tolerance、超时边界与空组默认值。
差分测试覆盖这些条件的组合，避免以改变选组语义换取性能。

在同一 release 测试二进制中比较 500/2000 成员的完整排序与首选扫描：

```bash
cargo test --release -p spike-core --lib url_test_first_cost -- --ignored --nocapture
```

每种算法输出五组、每组 1,000 次查询的每次平均耗时及其中位数。fixture 构造不计时，两个算法都包含
最终首选名称的复制。这是无网络 I/O 的局部查询成本，不代表数据面吞吐、锁争用尾延迟或跨硬件性能承诺。

## 嵌套组健康投影

组健康读取在一次不可变状态借用内复用共享子组的计算结果，不跨状态更新保存结果。
缓存身份包含组、深度，以及经成员或成员自身 underlying 可达、可能影响循环判断的祖先。
每个 engine 的可达性预计算最多保存 65,536 个依赖条目，每次读取最多缓存 4,096 个上下文。
预算不足时退回普通计算，不截断成员或放宽链路校验，也不承诺任意循环图都具有线性开销。

固定 fixture 覆盖 500/2000 个直接叶子，以及 8/12 层共享 load-balance 子树：

```bash
cargo test -p spike-core --lib --release --all-features \
  contextual_group_projection_cost -- --ignored --nocapture --test-threads=1
```

每档输出五组、每组 20 次投影的每次平均耗时及中位数。构造 engine、依赖预计算和 fixture
不计时；每次投影包含状态读锁和返回结果构造，不含网络 I/O。确定性回归检查 12 层 fixture
从 8,191 次子组计算减少到最多 26 次，且与关闭缓存时的结果一致；另覆盖祖先循环、不同
underlying 的 TCP/UDP 样本、深度边界和状态更新。耗时不是锁争用尾延迟或数据面吞吐指标。

本地对比使用 Apple M5 Max、aarch64 macOS、Rust 1.98.1，以及 release 的
`opt-level="s"`、fat LTO、单 codegen unit；两次使用同一 fixture 和编译配置。
基线为未启用投影缓存的实现，下面是每次投影耗时的五组中位数：

| Fixture | 无缓存 | 有缓存 |
|---|---:|---:|
| 平铺 500 叶子 | 402.735 µs | 407.581 µs |
| 平铺 2000 叶子 | 1039.141 µs | 1057.689 µs |
| 共享 8 层 | 280.183 µs | 15.812 µs |
| 共享 12 层 | 4796.735 µs | 25.045 µs |

共享图的重复计算明显减少；平铺场景的约 1%–2% 差异没有置信区间，不能据此判断稳定回退。
此测量也没有覆盖构造耗时、内存占用、并发锁争用或 Linux 数据面性能。

## DNS 淘汰与日志分页

Criterion 的 `dns_cache_eviction` 覆盖 256/4096/16384 项缓存的精确最旧项淘汰；
`event_log_snapshot` 覆盖相同规模的日志和事件保留窗口，分别测最近日志、增量日志和混合事件分页。
两个 group 均提供同一二进制中的旧算法参考与当前实现，方便隔离算法差异。参考实现只在测试或
`bench-internals` 下编译，不进入普通发布物。

DNS 淘汰保留当前访问时钟与域名排序的精确选择，仅去掉全量域名复制和堆重建；日志分页保留
sequence、next_sequence、truncated 和过滤语义，以双有序 ring 合并代替收集全部匹配项后排序。
这些微基准不包含真实 DNS 网络等待，也不能代替多客户端并发下的锁等待和连接尾延迟测量。

```bash
cargo bench --locked --features bench-internals --bench hotpath -- \
  'dns_cache_eviction|event_log_snapshot'
```

## Dashboard DNS 记录

`dns_records/json` 按域名倒序生成本地 IPv4 映射，关闭系统 hosts 文件读取，使用空的地理数据库。
计时包含读取记录、生成地址信息、构造两个返回数组和序列化 JSON。配置解析和网络传输不计时。
每次请求都会重新读取数据。先按名称去掉旧配置接口中已有对应映射的条目，再选取可见前缀。
同名映射仍按声明顺序返回。系统记录和动态记录依次补足剩余行，动态记录和缓存摘要共用一次快照。

在 Apple M5 Max、aarch64 macOS、Rust 1.100.1 上，以 `894a927` 为基线，使用同一 release 配置，
轮换运行两个二进制各三轮，取 Criterion 每轮耗时估计的中位数。

| 本地映射 | 返回记录 | 原耗时 | 现耗时 | 加速比 |
|---:|---:|---:|---:|---:|
| 32 | 32 | 28.61 µs | 20.08 µs | 1.42× |
| 4,096 | 4,096 | 15.31 ms | 2.42 ms | 6.32× |
| 32,768 | 4,096 | 755.19 ms | 3.52 ms | 214× |

最大一组的三轮耗时为 750–823 ms 和 3.49–6.57 ms。收益随本地映射数增长，
只反映记录页的生成时间，不代表 DNS 查询延迟。

```bash
cargo bench --locked --features bench-internals --bench hotpath -- \
  '^dns_records/' --warm-up-time 0.3 --measurement-time 1 --sample-size 10 --nresamples 5000 --noplot
```

## HTTPS 检查名单匹配

`mitm_hosts` 测量从已解析的名单判断主机和端口是否匹配。名单包含多条 `*.子域` 模式和最后
一条精确排除项。普通请求使用 443 端口，SNI 用例在 8443 上同时命中包含项和排除项。
计时不含名单解析、索引构建、证书或 TLS 握手。

不足 32 项时沿用顺序匹配。较大的名单按端口分别索引精确域名和简单子域名。
任意一条匹配的排除项都能否决包含项。复杂通配符、IP、CIDR 和特殊主机标记仍逐项匹配，
全部由这些模式组成的名单没有索引收益。

在 Apple M5 Max、aarch64 macOS、Rust 1.100.1 上使用相同 release 配置，
以加入同一基准的顺序匹配实现为对照。每组各三轮，取 Criterion 估计值的中位数。

| 项数 | 匹配场景 | 原耗时 | 现耗时 | 加速比 |
|---:|---|---:|---:|---:|
| 8 | 尾部命中 | 36.67 ns | 35.94 ns | 1.02× |
| 8 | 未命中 | 37.18 ns | 34.36 ns | 1.08× |
| 8 | SNI 排除 | 40.16 ns | 38.52 ns | 1.04× |
| 1,000 | 尾部命中 | 4.40 µs | 84.54 ns | 52× |
| 1,000 | 未命中 | 3.85 µs | 72.29 ns | 53× |
| 1,000 | SNI 排除 | 4.29 µs | 73.43 ns | 58× |
| 10,000 | 尾部命中 | 42.85 µs | 85.31 ns | 502× |
| 10,000 | 未命中 | 37.49 µs | 72.27 ns | 519× |
| 10,000 | SNI 排除 | 40.41 µs | 75.61 ns | 534× |

```bash
cargo bench --locked --features bench-internals --bench hotpath -- \
  '^mitm_hosts/' --warm-up-time 0.3 --measurement-time 1 --sample-size 30 --nresamples 5000 --noplot
```

## 代理端点解析

`endpoint_dns/capture_hostname` 测量 helper TUN 下 connector 每次拨号解析代理服务器域名的开销。fixture
注册一个冻结的系统 resolver 快照，其唯一上游是回环地址上的 UDP 服务器，对每个查询回答一条 TTL 为 300 秒
的 A 记录。改动前每次拨号都完成一次 UDP 往返；改动后在 TTL 内复用答案，因此改动后测到的是命中路径。

本地对比使用 Apple M5 Max、aarch64 macOS、Rust 1.98.1 和 release profile，改动前后的 `hotpath` 二进制
交替各运行三轮，下表为单次解析耗时的三轮中位数：

| Benchmark | 改动前 | 改动后 | 倍数 |
|---|---:|---:|---:|
| `endpoint_dns/capture_hostname` | 144.8 µs | 202.4 ns | 716 |

同一项三轮之间最多相差 10%（改动前）。回环往返不含真实网络 RTT；真实上游下，每次命中省下一次完整 DNS
往返。首次拨号和 TTL 到期后的拨号仍需查询。只有 macOS 为该 group 提供 fixture，其他平台上它为空，因此
门禁把它列为非必需 group。

```bash
cargo bench --locked --features bench-internals --bench hotpath -- '^endpoint_dns/'
```

## 进程元数据查询

`process_lookup/tcp_burst/<N>` 同时为本进程持有的 N 条回环 TCP 连接查询所属进程，模拟一批新连接同时进入
进程规则。查询放弃时会提前返回，所以基准先输出命中本进程的条数，避免把失败误读为变快。

改动前每次查询独占一次完整扫描：macOS 遍历全部进程的 socket，Linux 读取 `/proc/net/*` 并遍历
`/proc/<pid>/fd`。最多 4 个扫描并发，其余查询排队。改动后查询进入等待队列，空闲扫描一次取走队列里的全部
查询，扫描完按各自 flow 作答，再回头处理扫描期间新到的查询。Linux 对整批 flow 只读一次 socket 表、只遍历
一次 `/proc/<pid>/fd`。一次扫描只回答开始前已排队的查询，这些查询各自扫描也会看到同样的系统状态，因此
匹配、歧义和权限判定不变。并发上限仍为 4，两段 100 ms 等待也不变：等不到扫描报告 `busy`，等不到结果报告
`timeout`。等待队列上限 4096 项，满时先清理已放弃的查询，仍满则立即报告 `busy`。

本地对比使用 Apple M5 Max、aarch64 macOS、Rust 1.98.1 和 release profile，系统约 780 个进程。改动前后的
`hotpath` 二进制交替各运行三轮，下表为一批查询总耗时的三轮中位数：

| Benchmark | 改动前 | 改动后 | 倍数 |
|---|---:|---:|---:|
| `process_lookup/tcp_burst/1` | 1.437 ms | 1.448 ms | 1.0 |
| `process_lookup/tcp_burst/16` | 10.68 ms | 2.287 ms | 4.7 |
| `process_lookup/tcp_burst/64` | 42.30 ms | 4.165 ms | 10.2 |
| `process_lookup/tcp_burst/256` | 104.3 ms | 5.892 ms | 17.7 |

同一项三轮之间最多相差 4%。改动后每轮全部命中。改动前 256 条的一批每轮只有 132–140 条命中，其余查询
等满 100 ms 后报告 `busy`，所以这一行的改动前耗时被超时截断，倍数不代表同等工作量。单条查询仍是一次完整
扫描，扫描本身的开销随宿主进程数和 socket 数增长。上表只有 macOS 数据，Linux 批量路径还没有同类基线。

规则不读取进程信息时，TUN/TPROXY 的新 UDP flow 与 TCP 连接一样不等待查询，首包不再承担一次扫描（上表单条
约 1.4 ms，扫描饱和时最多两段 100 ms 等待）。查询在后台完成后补写连接记录。

```bash
cargo bench --locked --features bench-internals --bench hotpath -- '^process_lookup/'
```

## Connection snapshot contention

`connection_contention` 是独立的并发测量 target。它在 1 万和 5 万条活跃连接下，
分别使用 0、1、3、10 个并发 snapshot reader，对 256 次连接创建/结束操作记录
p50、p95、p99 和最大延迟，并逐组输出 JSON：

```bash
cargo bench --locked --features bench-internals --bench connection_contention
```

该测量用于同机比较 connection snapshot 读取对生命周期写入的争用，不是产品使用
示例，也不构成跨硬件性能承诺。

## Dashboard 连接增量轮询

`capture_filter` 通过连接日志和控制层读取 1,000 条已结束的 HTTP 连接。计时包含游标校验、
筛选、生成返回的 ID 列表，不含 HTTP 传输、JSON 编码或客户端绘制。默认过滤条件保留
全部 ID。通配符用例保留一半 ID，命中项总在最后一条。所有游标都有效，轮询期间没有新增连接。

同一日志只保留一组过滤条件下的可见标记和 ID，空间受历史窗口限制。新连接结束时只匹配新增的
前缀，尾部淘汰的记录随之移出。活动连接每次重新检查，客户端拿到的新增行始终按各自的游标确定。
`alternating_1000` 让两个客户端交替查询，它们只在是否隐藏 UDP 上有区别，得到的 HTTP 记录
相同，每轮都要重新筛选。通配符匹配按字节处理 `?`，先匹配 `*` 两侧固定的开头和结尾，
再依次查找中间片段。

Apple M5 Max、aarch64 macOS、Rust 1.100.1，release 配置。基线为 `894a927`，
每个二进制分别运行三轮，取 Criterion 估计值的中位数。交替筛选列只测新实现。

| 过滤条件 | 原重复轮询 | 现重复轮询 | 加速比 | 现交替筛选 |
|---|---:|---:|---:|---:|
| 默认 | 134.07 µs | 0.453 µs | 296× | 36.59 µs |
| 1 条通配符 | 1.001 ms | 0.431 µs | 2,324× | 62.07 µs |
| 16 条通配符 | 17.42 ms | 0.807 µs | 21,577× | 395.42 µs |

```bash
cargo bench --locked --features bench-internals --bench hotpath -- \
  '^capture_filter/' --warm-up-time 0.3 --measurement-time 1 --sample-size 10 --nresamples 5000 --noplot
```

## 连接记录与事件日志

`connection_log_lifecycle/<W>` 和 `connection_log_recorded/<W>` 在 W 个 worker 上并发运行 W 个任务，每个任务
依次建立并结束 64 条连接。前者不挂事件日志，只测连接表；后者像嵌入式 runtime 一样挂上 2,000 条事件日志和一个
广播订阅者，并在建立与结束之间写入透明代理连接的进程、客户端、决策路径和最终路由。每条连接因此发布
`connection.started`、`connection.process-resolved`、`connection.client-resolved` 和 `connection.finished` 四条事件。

改动前，每条事件在日志锁内深拷贝两份，事件日志和广播各存一份，发布者再持有原件，三份各自释放。改动后三者共享
同一个不可变的 `Arc<ControlEvent>`。事件在加锁前构造，锁内只分配序号和时间戳、入队并广播。序号与广播顺序、保留
上限、淘汰游标、分页、SSE 和 FFI 输出都不变。广播 ring 中还没被所有订阅者读走的事件也不再单独占一份内存。

本地对比使用 Apple M5 Max、aarch64 macOS、Rust 1.98.1 和 release profile，改动前后的 `hotpath` 二进制交替
各运行三轮，下表为每批连接总耗时的三轮中位数：

| Benchmark | 改动前 | 改动后 | 倍数 |
|---|---:|---:|---:|
| `connection_log_lifecycle/1` | 44.81 µs | 44.16 µs | 1.0 |
| `connection_log_lifecycle/8` | 551.6 µs | 553.3 µs | 1.0 |
| `connection_log_recorded/1` | 767.1 µs | 369.3 µs | 2.1 |
| `connection_log_recorded/8` | 7.848 ms | 4.085 ms | 1.9 |

同一项三轮之间最多相差 7%。例外是改动前 `connection_log_recorded/8` 的一轮慢了 30%，它不影响中位数。单 worker
下，每条带记录的连接从约 12.0 µs 降到 5.8 µs。基准里的订阅者不读取事件；真实订阅者（例如 SSE 客户端）读取时，
仍要各自把事件序列化一次。

随后一步处理 `connection.started`、`connection.process-resolved` 和 `connection.client-resolved` 的载荷。改动前，建立
连接和写入元数据时先克隆地址、策略名和进程或客户端元数据，没有事件日志也照样克隆。有事件日志时再用这些副本
组装一份 JSON，发布时又整体转换一次，载荷因此构建两次。改动后三条事件使用借用这些字段的带类型结构，在取连接表
锁之前只序列化一次，字段不再克隆。没有事件日志时不序列化。事件字段、取值和 JSON 输出不变。这一步前后的二进制
按同样方式交替各运行三轮：

| Benchmark | 改动前 | 改动后 | 倍数 |
|---|---:|---:|---:|
| `connection_log_lifecycle/1` | 44.41 µs | 41.50 µs | 1.07 |
| `connection_log_lifecycle/8` | 552.0 µs | 535.4 µs | 1.03 |
| `connection_log_recorded/1` | 351.8 µs | 291.1 µs | 1.21 |
| `connection_log_recorded/8` | 3.826 ms | 3.294 ms | 1.16 |

同一项三轮之间最多相差 4%，`connection_log_lifecycle/8` 的差距与此相当。此表的改动前与上表的改动后是同一个
二进制，但属于另一次测量，两次相差约 5%，所以两张表只宜各自比较。单 worker 下，每条带记录的连接从约 5.5 µs
降到 4.5 µs。

```bash
cargo bench --locked --features bench-internals --bench hotpath -- '^connection_log_(lifecycle|recorded)/'
```

最后一步处理 `connection.finished`。它的载荷是整条连接记录，改动前每条连接结束时都转成 JSON，但大多数事件直到
被淘汰也没人读。改动后事件只引用连接表里那份不可变的记录，快照、SSE 或 FFI 读取时才生成 JSON。快照在释放日志锁
之后生成载荷，不会挡住发布者。事件字段、取值和 JSON 输出不变。

测量方法见下一节，改动前后交替各运行三轮，取中位数，期间没有事件订阅者。“改动前”已包含下一节的两步：

| 指标 | 改动前 | 改动后 |
|---|---:|---:|
| 新建 SOCKS5 连接 | 6583/s | 8973/s |
| 新建 HTTP CONNECT 连接 | 4827/s | 6958/s |
| 小请求 | 5400/s | 6600/s |
| 每条新 SOCKS5 连接的 CPU | 584 µs | 500 µs |
| 新建连接测试的内存峰值 | 39 MB | 31 MB |
| 2,000 条 SOCKS5 连接关闭后的驻留内存 | 57 MB | 37 MB |
| 2,000 条 HTTP CONNECT 连接关闭后的驻留内存 | 60 MB | 39 MB |

有订阅者时，每个订阅者读取这条事件都要生成一次 JSON，这部分 CPU 从连接结束时移到读取时，不会省掉。

## 每条连接的任务大小

`async fn` 会给传入的 future 参数和正在等待的 future 各留一份空间，所以每多一层接收 future 的包装函数，状态机就
大一倍。叶子策略拨号的状态机为 24 KB，外面套着流量归属和代理 DNS 两层作用域。改动前，每次拨号因此先申请一块
105 KB 的内存，作用域内部再申请两块 26 KB。改动后先把拨号装箱，再交给两层作用域，每次只申请一块 24 KB。拨号
顺序、超时和取消行为不变。

本地对比使用 12 线程 x86_64 Linux 和 release profile 的 musl 静态二进制，负载程序、代理和源站都在同一台机器的
回环地址上，4 个并发。改动前后交替各运行两轮，下表取中位数。小请求走 HTTP 代理，每条客户端连接发 200 个请求，
每个响应 4 KB：

| 指标 | 改动前 | 改动后 |
|---|---:|---:|
| 新建 SOCKS5 连接 | 4731/s | 5762/s |
| 每条新连接的 CPU | 727 µs | 671 µs |
| 小请求 | 4400/s | 5400/s |
| 每个小请求的 CPU | 406 µs | 330 µs |

musl 分配器只有一把全局锁，申请这种大小的内存也更慢，其他平台的提速没有测量。

入站连接有同样的问题。改动前，每条 HTTP 连接的状态机为 240 KB：请求处理本身为 120 KB，外面的作用域再留一份；
这 120 KB 里又有 115 KB 只供 MITM 会话使用。所有监听器共用的连接任务还给 MTProto 会话留了 51 KB。改动后，请求
处理先装箱再进入作用域，MITM 和 MTProto 会话用到时才申请。HTTP 连接的状态机降到 49 KB，连接任务从 52 KB 降到
23 KB。协议行为、超时和取消不变。

测量方法同上，改动前后交替各运行两轮，取中位数。“驻留内存”是整个进程的 RSS，启动时为 21 MB：

| 指标 | 两步之前 | 两步之后 |
|---|---:|---:|
| 新建 SOCKS5 连接 | 4795/s | 6567/s |
| 新建 HTTP CONNECT 连接 | 3955/s | 4813/s |
| 小请求 | 4400/s | 5300/s |
| 2,000 条空闲 SOCKS5 连接的驻留内存 | 201 MB | 126 MB |
| 2,000 条空闲 HTTP CONNECT 连接的驻留内存 | 454 MB | 166 MB |
| 200 条 HTTP 满速下载的内存峰值 | 70 MB | 43 MB |
| 200 条 SOCKS5 满速下载的内存峰值 | 42 MB | 32 MB |

满速下载的吞吐量和每 GiB CPU 在波动范围内。

## Linux 原始 TCP splice

Linux 的 `relay` 在两端均为内核 TCP socket 且只剩已知身份包装层时，以每方向一条非阻塞
pipe 执行 socket → pipe → socket。使用 `SPLICE_F_MOVE | SPLICE_F_NONBLOCK`，等待 Tokio
socket 的读写就绪；pipe 始终先完全排空再填充，因此不额外注册 pipe 的就绪事件。
这是避免用户态中转缓冲，不保证内核内部不复制；`SPLICE_F_MOVE` 是内核提示，见
[splice(2)](https://man7.org/linux/man-pages/man2/splice.2.html)。

准入包括 DIRECT、拨号后返回原始 TCP 的出站，以及内核 TCP 的 TPROXY/redirect、端口转发、
SOCKS5 和 HTTP CONNECT。已消费的 sniff/握手剩余字节先走普通写入，并按原包装层边界计数，
避免重复累计物理接收字节。加密/TLS、MITM/HTTP 检查、脚本、SIP003、限速和未知包装层不被
解包；用户态 TUN TCP 栈、非 Linux 平台继续 copy。HTTP 记录尚未结束时不转换缓冲层。

splice 的实际读取/写入量进入原来的物理流量、连接流量、首字节与活动记录；完成、半关闭、
错误分类、空闲超时、Control API 终止和 abort 回收共用原有 relay 生命周期。每条活动流多用
4 个 pipe fd，pipe 容量采用内核默认值，不调整系统设置。pipe 创建失败直接保留 copy；
syscall 不支持时，已经进入 pipe 的字节先排空再续接 copy，既不丢弃也不重放数据。
未增加运行配置或长期后台任务。

### 2 GiB 回环对照

基准包括同一进程里的生产者、消费者、完整计数包装层与 relay；user/sys CPU 是整个进程
全部线程的时间，不是单独 relay 线程。命令只创建回环 socket，不启动代理引擎或修改路由：

```sh
cargo bench -p spike-core --features bench-internals --bench direct_relay -- --copy-only --rounds 3
cargo bench -p spike-core --features bench-internals --bench direct_relay -- --rounds 5
```

默认每轮 2 GiB，第二条命令交替测量强制 copy 和生产选择路径，输出每轮 JSON。可用
`--bytes`、`--rounds` 调整工作量，仅影响基准。原生 x86_64 Linux 6.12、4 个逻辑 CPU、
Rust 1.99.0、项目 bench/release 优化设置、2 个 Tokio worker 的最终复测如下；五轮各列分别取中位数，
总 CPU 先按每轮 user+sys 求和再取中位数：

| 路径 | GiB/s | wall 秒 | user 秒 | sys 秒 | 总 CPU 秒 |
|---|---:|---:|---:|---:|---:|
| 强制 copy | 1.147 | 1.744 | 0.166 | 2.876 | 3.043 |
| 生产选择的 splice | 1.777 | 1.125 | 0.106 | 1.944 | 2.042 |

最终复测的吞吐增加约 54.9%，总 CPU 减少约 32.9%。同环境先前五轮交替初测为
copy 1.318 / splice 1.614 GiB/s（约 +22.5%），总 CPU 2.848 / 2.366 秒（约 −16.9%）。
独立的优化前三轮 copy 基线中位数为 1.197 GiB/s（范围 0.971–1.209）。两次对照都显示收益，
但幅度存在明显环境波动，不将单次增幅视为固定保证；比较应使用同一二进制的交替对照。
该结果不是 ARM 路由器、真实 TPROXY/WAN、限速或 TLS 的
吞吐结论；本次没有部署或接触路由器，后续应在目标硬件用相同基准复测。

## 流量计数

`traffic_accounting/<N>` 让 N 条连接同时转发。与引擎的 relay 一样，每条连接的两个方向各占一个线程：一个从客户端
读、向远端写，另一个从远端读、向客户端写。两端都是内存流，不经过 socket，也不拷贝数据，计时只包含每个 16 KiB
分块的活动标记和字节计数。所有连接共用一份运行时指标。结果是一个方向转发一个分块的平均耗时。真实转发还有系统
调用和拷贝，计数在总耗时中的占比要低得多。该组依赖线程调度，噪声较大，不纳入回归门禁。

改动前，每个分块都用 CAS 循环把字节数累加到进程级的上传或下载总量上。所有转发线程争用这两个计数器，而且两者
相邻，落在同一条缓存行上。改动后每个总量分成 32 片，每片独占一条 128 字节缓存行。线程第一次计数时按轮转分到
一片，读取时把各片求和。各计数器的累加也从 CAS 循环改成一次 `fetch_add`，溢出时仍固定在 `u64::MAX`。控制面、
Prometheus 和流量历史读到的总量不变。

本地对比使用 Apple M5 Max、aarch64 macOS、Rust 1.98.1 和 release profile，改动前后的 `hotpath` 二进制交替各
运行三轮，下表为三轮中位数：

| Benchmark | 改动前 | 改动后 | 倍数 |
|---|---:|---:|---:|
| `traffic_accounting/1` | 361.4 ns | 240.1 ns | 1.51 |
| `traffic_accounting/2` | 369.0 ns | 253.8 ns | 1.45 |
| `traffic_accounting/4` | 628.5 ns | 428.9 ns | 1.47 |
| `traffic_accounting/8` | 775.4 ns | 482.1 ns | 1.61 |

改动后的 `traffic_accounting/2` 三轮最多相差 15%，其余各项不超过 9%。4 条和 8 条连接分别用 8 个和 16 个线程，
超过了这台机器的 6 个 Super 核，部分线程会跑在较慢的 Performance 核上。

随后一步处理每条连接内部的计数。改动前，两个方向的线程每转发一个分块都要标记活动时间，对微秒和毫秒两个时间戳
各做一次 `fetch_max`，即使另一个方向已经写入同样新的值。下行线程每次读到远端数据，还要对首字节标记做一次必然
失败的 CAS。上传计数、下载计数和毫秒时间戳又挤在同一条缓存行上。这些原子写每次都要从另一个线程手里夺回缓存
行。改动后先读取，时间确实更新时才执行 `fetch_max`；首字节标记已经置位时直接返回。上传与下载计数各占一条
128 字节缓存行，与很少写入的时间戳和首字节标记分开。活动时间、首字节延迟和字节计数的结果都不变。每条连接的
计数器分配从 48 字节增加到 512 字节。这一步前后的二进制按同样方式交替各运行三轮：

| Benchmark | 改动前 | 改动后 | 倍数 |
|---|---:|---:|---:|
| `traffic_accounting/1` | 242.7 ns | 98.3 ns | 2.47 |
| `traffic_accounting/2` | 261.3 ns | 101.4 ns | 2.58 |
| `traffic_accounting/4` | 428.6 ns | 108.7 ns | 3.94 |
| `traffic_accounting/8` | 485.4 ns | 113.2 ns | 4.29 |

同一项三轮之间最多相差 12%。此表的改动前与上表的改动后是同一个二进制，两次测量相差不超过 3%。改动后，线程数
超过 Super 核时耗时也几乎不再上升，可见上表 4 条和 8 条连接的增幅主要来自缓存行争用，而不是 Performance 核。
只改为先读后写、不拆分缓存行时快 1.6–2.1 倍，但结果随内存布局波动，三轮之间最多相差 47%。

```bash
cargo bench --locked --features bench-internals --bench hotpath -- '^traffic_accounting/'
```

## TUN 包驱动

`tun_driver` 在 AF_UNIX 数据报 socket pair 上运行真实的 `run_tun_driver`：一端作为 raw IP
包队列交给驱动，另一端由独立线程上的 smoltcp 客户端栈读写，不创建网卡，也不改路由。
驱动运行在 2 个 worker 的 Tokio runtime 中，使用默认的 UDP 优先调度。每轮先建立
0、1,024 或 4,096 条空闲流和一条活动流；空闲流在驱动侧保持 established 但不再收发，
用于暴露驱动每次唤醒都按流付出的成本。客户端随后丢弃自己一侧的空闲 socket，不发送
FIN 或 RST，并把活动 socket 移入新的 `SocketSet`：smoltcp 移除 socket 后仍保留空槽，
每次轮询都要扫描，否则客户端自身的按流成本会混入结果。预热 0.5 秒后测量 2 秒，每轮
输出一行 JSON：

- `download`/`upload`：活动流上的单向 TCP 批量传输，报告接收方收到的 payload 吞吐；
- `echo`：一次只有一个 64 字节请求在途，另报告平均往返时间；
- `udp_ingress`：客户端每轮写入 64 个 1,200 字节数据报，报告驱动交给 UDP relay 的
  payload 吞吐，此时 `tun_packets_per_s` 是客户端写入的 offered load，过载丢弃计入结果；
- `udp_egress`：relay 侧持续发送 1,200 字节回包，报告客户端收到的 payload 吞吐。

其余场景的 `tun_packets_per_s` 是客户端从 socket pair 读到和写入的数据报总数。

```bash
cargo bench --locked --features bench-internals --bench tun_driver
cargo bench --locked --features bench-internals --bench tun_driver -- echo udp
```

参数按子串筛选场景。`cargo test` 执行该 target 时不测量，只以 0 条空闲流把每个场景
冒烟运行 0.1 秒。该 target 只支持 Linux 和 macOS。socket pair 没有 utun 或 Network
Extension 的内核排队与拷贝，数字只反映驱动和用户态协议栈本身。两端尽力把收发缓冲设为
4 MiB，但系统可能限制上限；macOS 接收端满时发送端收到 `ENOBUFS` 而不会变为不可写，
客户端会短暂退避。因此不同平台的数字不可直接比较，只用于同机前后比较。

驱动每轮循环先消耗一个 Tokio 协作预算单位。TUN 队列的就绪等待不计入预算，队列持续
可读时驱动从不返回 Pending，而被它唤醒的 relay 任务停在同一 worker 不可窃取的 LIFO
槽里，得不到运行。确定性回归测试在 socket pair 中预先写入 200 个 UDP 包，要求接收方在
驱动转发完整批之前就能运行。

本地对比使用 Apple M5 Max、aarch64 macOS、Rust 1.98.1，以及 release 的
`opt-level="s"`、fat LTO、单 codegen unit；修复前后的二进制交替各运行两轮。
下表为 `udp_ingress` 交付吞吐（MB/s）的两轮中位数：

| 空闲流 | 修复前 | 修复后 |
|---:|---:|---:|
| 0 | 0 | 950.7 |
| 1,024 | 0 | 67.8 |
| 4,096 | 0 | 18.0 |

修复前测量窗口内 relay 收到的数据为 0。其余场景两轮中位数的差异在 ±4% 以内，
且两轮区间重叠，不能据此判断回退或提升。

### 按流分发

每条被截获的 TCP 流拥有只含自身 socket 的 smoltcp `SocketSet`。入口按四元组把段交给所属
流，未知流的段交给一个不含 socket 的集合，由 smoltcp 回复 RST；出口只轮询待发队列里的流，
每条流下一次的 socket 定时器或握手期限存放在按时间排序的集合中。一轮协议栈轮询的成本
因此只随本轮到达的段、到期的定时器和有待发数据的流增长，与打开的流数无关。发送队列满时
入口暂停，因为段可能需要立即回复；被打断的流排到待发队列末尾，等队列腾出空间后继续。
流表仍使用标准库带随机密钥的 SipHash，避免可控的源端口制造哈希碰撞；IPv4 四元组按两个
整数写入哈希。

共享 `SocketSet` 时还有一个错配问题：握手期间收到 RST 的 socket 会回到监听状态，同一目的
地址的下一个 SYN 即使来自另一个客户端也会被它接住，连接以前一个客户端的源地址交给规则
匹配和进程识别。按四元组分发后，段只会到达自身流的 socket。

Criterion 的 `tun_flow_transitions` 在 200、2,000 和 10,000 条空闲的 established 流下测量
一轮协议栈轮询；`tun_tcp_transfer` 在不经 socket 的单流回环上测量 1 MiB 上传和下载：

```bash
cargo bench --locked --features bench-internals --bench hotpath -- \
  'tun_flow_transitions|tun_tcp_transfer'
```

对比环境同上，基线为共享 `SocketSet` 的实现，其 `tun_flow_transitions` 按同样方式改为
测量一轮轮询。空闲轮询的 Criterion 估计值：

| 流数 | 共享集合 | 按流分发 |
|---:|---:|---:|
| 200 | 514.6 ns | 28.7 ns |
| 2,000 | 5.79 µs | 29.0 ns |
| 10,000 | 31.18 µs | 29.1 ns |

两个 `tun_driver` 二进制以相同配置构建并保留行号表，交替各运行三轮，下表为中位数：

| 场景 | 空闲流 | 共享集合 | 按流分发 |
|---|---:|---:|---:|
| download（MB/s） | 0 | 574.2 | 584.4 |
| download（MB/s） | 1,024 | 32.0 | 582.0 |
| download（MB/s） | 4,096 | 9.0 | 571.5 |
| upload（MB/s） | 0 | 534.3 | 524.8 |
| upload（MB/s） | 1,024 | 35.0 | 529.2 |
| upload（MB/s） | 4,096 | 9.3 | 527.2 |
| echo（µs） | 0 | 8.45 | 8.53 |
| echo（µs） | 1,024 | 98.2 | 8.51 |
| echo（µs） | 4,096 | 376.0 | 8.55 |
| udp_ingress（MB/s） | 0 | 1,002.1 | 1,020.5 |
| udp_ingress（MB/s） | 1,024 | 69.5 | 983.9 |
| udp_ingress（MB/s） | 4,096 | 18.2 | 1,019.0 |
| udp_egress（MB/s） | 0 | 824.0 | 839.2 |
| udp_egress（MB/s） | 1,024 | 59.0 | 820.9 |
| udp_egress（MB/s） | 4,096 | 17.4 | 839.3 |

单条流时按流分发有固定代价：驱动每读写一个包就轮询一次协议栈，每轮多出入口和出口各
一次流表查找以及待发队列记账。0 条空闲流时，`upload` 在上表中低 1.8%，在另一次独立的
三轮测量中低 3.2%，两次的三轮区间都不重叠；`download` 在上表中高 1.8%，另一次低 2.5%，
只有后一次区间不重叠；`udp_ingress` 在上表中高 1.8% 且区间不重叠，另一次却低 1.8%，
方向不一致；`echo` 和 `udp_egress` 两次的区间都重叠。`tun_tcp_transfer` 没有系统调用，
放大了每段成本：上传由 469.0 µs 增至 517.3 µs（+10%），下载由 447.9 µs 增至 453.8 µs
（+1%）；上传时两种实现每 MiB 收发的数据段和 ACK 数相同。

### 批量读写

驱动每次队列可读时最多连续读 32 个包，可写时最多连续写 32 个包，读到 `WouldBlock`、入口
队列已满、发送队列取空或遇到错误时提前结束，之后才再轮询一次协议栈。批内每多处理一个包
仍消耗一个 Tokio 协作预算单位，上面的突发让步测试不受影响。对比环境同上（Rust 1.99.0），
两个 `tun_driver` 二进制交替各运行三轮，下表为中位数：

| 场景 | 空闲流 | 逐包 | 批量 |
|---|---:|---:|---:|
| download（MB/s） | 0 | 566.7 | 574.0 |
| download（MB/s） | 4,096 | 563.7 | 569.9 |
| upload（MB/s） | 0 | 515.7 | 594.3 |
| upload（MB/s） | 4,096 | 516.0 | 595.4 |
| echo（µs） | 0 | 9.00 | 9.00 |
| udp_ingress（MB/s） | 0 | 896.2 | 998.6 |
| udp_ingress（MB/s） | 4,096 | 935.3 | 1,005.3 |
| udp_egress（MB/s） | 0 | 792.4 | 851.2 |
| udp_egress（MB/s） | 4,096 | 808.2 | 844.2 |

`upload` 提升约 15%，三轮区间不重叠；UDP 两个方向提升 4%–11%；`download` 和 `echo`
的差异在 ±1.5% 以内。下载方向每轮协议栈轮询本来就产出多个段，瓶颈不在驱动循环。

### 包缓冲复用

包缓冲写完后回到池里，供下一个包使用。原来回收时清空缓冲，smoltcp 发包前又把整个包填零，
随后逐字节覆盖。现在回收时保留旧内容，只有新包比旧内容长时才给多出的部分填零。smoltcp 会写满
它发出的每个包，回归测试用填满 `0xff` 和填零的缓冲各跑一遍相同的 IPv4、IPv6 会话（含丢包后的
SACK、FIN 和 RST，分别开关校验和卸载），要求发出的包逐字节相同，避免把旧包内容带给别的流。

2026-12-31，Apple M5 Max、aarch64 macOS、Rust 1.100.1，改动前后的 `hotpath` 二进制交替各运行三轮。
`tun_tcp_transfer/download` 的中位数由 229.1 µs 降到 220.5 µs（−3.8%），三轮区间不重叠；`upload` 的
区间重叠，不能算作改进。

收包原来先读进固定的读缓冲，再复制到包缓冲。现在 512 字节以上、没有链路头的帧直接与包缓冲对调，
换来的缓冲用于下一次读取；更短的帧仍然复制，因为补齐一个读缓冲比复制短帧更贵。macOS 的 utun 帧带
4 字节地址族头，仍然复制。Linux 的 vnet 队列和 Windows 的命名管道还有一次从自身缓冲取出包的复制，
这里省掉的是之后的那一次。

下表比较两项改动之前和之后的 `tun_driver`，环境同上，交替运行 `upload` 八轮、`download` 五轮，有其他
编译同时运行的轮次作废重跑。CPU 为整个进程（含客户端线程）的时间除以传输量，取中位数：

| 场景 | 改动前 | 改动后 |
|---|---:|---:|
| upload 用户态 CPU（ms / 100 MB） | 68.2 | 65.0 |
| upload 内核态 CPU（ms / 100 MB） | 143.3 | 144.4 |
| download 用户态 CPU（ms / 100 MB） | 66.4 | 65.0 |
| download 内核态 CPU（ms / 100 MB） | 171.3 | 171.2 |

`upload` 每侧各有两轮受到干扰，明显偏高；其余六轮的用户态区间不重叠，`download` 五轮的区间也不重叠。
驱动线程约 70% 的时间在 `read` 和 `writev` 里，吞吐的变化在 −2% 到 +5% 之间，与波动相当，不能算作吞吐
改进。

### 加宽接收窗口

TUN 栈每条流的接收 buffer 由 16 KiB 改为 256 KiB（合计预算 64 MiB，见 Linux 捕获指南），
发送 buffer 仍为 16 KiB。`tun_tcp_upload_rtt` 让回环 fixture 的每个包在两个方向各延迟
10 ms，测量客户端在 20 ms RTT 下上传 1 MiB：

```bash
cargo bench --locked --features bench-internals --bench hotpath -- 'tun_tcp_(transfer|upload_rtt)'
cargo bench --locked --features bench-internals --bench tun_driver -- upload
```

2026-11-16，macOS / Apple M5 Max，同机串行；基线把加宽后的接收 buffer 设回 16 KiB，其余不变。
Criterion 为估计中位数；两个 `tun_driver` 二进制交替各运行三轮，取中位数，CPU 为整个进程（含
客户端线程与建立空闲流）的 user+sys 时间除以传输量：

| 场景 | 16 KiB | 256 KiB |
|---|---:|---:|
| `tun_tcp_upload_rtt/20ms` | 793 KiB/s | 8.11 MiB/s |
| `tun_tcp_transfer/upload` | 683.5 µs | 552.2 µs |
| `tun_tcp_transfer/download` | 511.1 µs | 481.2 µs |
| `tun_driver` upload，0 条空闲流（MB/s） | 617.9 | 1,244.9 |
| `tun_driver` upload，1,024 条空闲流（MB/s） | 620.4 | 618.1 |
| `tun_driver` upload，4,096 条空闲流（MB/s） | 619.2 | 613.9 |
| `tun_driver` upload CPU（ms / 100 MB） | 239.3 | 231.2 |

20 ms RTT 时 16 KiB 窗口每个往返最多在途 16 KiB，上传约 0.8 MiB/s；加宽后约 10 倍。无延迟时
窗口不再频繁关闭，客户端每 MiB 等待窗口更新的次数减少，上传每字节耗时下降约 19%。下载
方向受发送 buffer 限制，差异在噪声范围内。`tun_driver` 的空闲流先于活动流建立，前 256 条已
用满 64 MiB 预算，活动流拿到 16 KiB，所以有空闲流时没有变化；这也是长连接很多时新连接的实际
情形。每字节 CPU 下降约 3%，在三轮波动范围内，不能算作 CPU 改进。预算不可省：macOS 上新分配
的 256 KiB 零页是惰性的，但释放后再分配会立刻占用物理内存，4,096 条流约 1 GiB。

## 透明 UDP 会话表

`transparent_udp_packet/<route>` 把一条已建立的 TUN/TPROXY UDP 流的数据报交给会话表，再从会话队列取出，
代替会话任务。计时覆盖会话表的查找、路由新鲜度检查和入队，不含出站发送。payload 缓冲区循环复用，不计分配。
`direct` 的路由是 `FINAL,DIRECT`；`group` 经过一个 select 组，路由里多一条组选择。该组暂不纳入回归门禁。

改动前，每个包都要克隆整条路由状态：策略键、落地策略名、组选择列表和目标 host。其实只有路由超过 5 秒缓存期、
需要后台刷新时才用得上这份副本。改动后每个包只克隆发送所需的 host，路由过期且还没有刷新任务时才复制整条路由。
刷新时机和刷新期间继续用旧会话发送的行为不变。

本地对比使用 Apple M5 Max、aarch64 macOS、Rust 1.98.1 和 release profile，改动前后的 `hotpath` 二进制在
负载较低的机器上交替各运行八轮，每个二进制各轮之间相差不到 5%。下表是八轮的中位数：

| Benchmark | 改动前 | 改动后 | 倍数 |
|---|---:|---:|---:|
| `transparent_udp_packet/direct` | 136.2 ns | 96.1 ns | 1.42 |
| `transparent_udp_packet/group` | 156.5 ns | 95.9 ns | 1.63 |

```bash
cargo bench --locked --features bench-internals --bench hotpath -- '^transparent_udp_packet/'
```

## DIRECT UDP 会话

`udp_direct_session/<destination>` 让一个配置了 DNS 解析器的 DIRECT UDP 会话把数据报发给本机 loopback 回显服务，
再把回包交给 channel，和 TUN 流的回包方式相同。每轮 16 个数据报。`ip` 的目标是 IP 字面量；`static_host`
的目标名由静态 `[Host]` 映射回答，代替解析器已缓存的域名，不访问网络。该组暂不纳入回归门禁。

一次往返约 11 µs，其中约 9 µs 是 loopback 收发的内核态时间，wall time 分辨不出会话循环里几十 ns 的变化。
所以会话循环的改动用每个数据报的用户态 CPU 时间衡量：在同一个会话上连续往返 20 万个数据报，用 `getrusage`
统计前后差值。

改动前，UDP 会话循环每一轮 `select!` 都新建一个空闲超时 `sleep`，每个数据报都要向运行时注册一个定时器再
取消。改动后每个会话只保留一个定时器，每轮把截止时间推后一个空闲超时。空闲超时的长度和“最后一个数据报之后
开始计时”的语义不变。TUN 的 DIRECT 流经过外层策略会话和内层 DIRECT 会话两层循环，两层都已改动；基准只经过
内层一层。

本地对比使用 Apple M5 Max、aarch64 macOS、Rust 1.98.1 和 release profile，改动前后的二进制交替各运行六轮，
每轮每个目标三次，共 18 次，两组数值基本不重叠。下表是中位数：

| 目标 | 改动前用户态 | 改动后用户态 | 内核态 |
|---|---:|---:|---:|
| `ip` | 1276 ns | 1244 ns | 约 9.1 µs |
| `static_host` | 1366 ns | 1334 ns | 约 9.1 µs |

回包方向，DIRECT 会话原来把来源地址格式化成字符串交给回包出口，channel 出口再复制一份 host 和 payload。
外层策略会话从出站协议收到的回包本来就是自有的 host 和 payload，交给 TUN 流的 channel 时也要再复制一次。
改动后，已持有的回包直接移交给 channel；DIRECT 会话只在 channel 出口格式化一次来源地址，SOCKS5 出口直接按
IP 编码，TPROXY 出口不格式化。TUN 的 DIRECT 流每个回包从三次 host 分配、两次 payload 复制减为各一次。

分配次数由计数分配器统计，含基准每次发送时复制 host 和 payload 的两次。基准只经过内层会话，每个数据报往返的
堆分配从 15 次减为 14 次，用户态时间 1248 ns 对 1242 ns，在波动范围内；外层会话省下的一次 host 分配和一次
payload 复制不在基准覆盖范围内。

DIRECT 会话按目标缓存解析出的地址。配置了 DNS 解析器时，原来只缓存失败的回答，成功的回答每个数据报都重新
向解析器查询，IP 字面量也不例外：一次带定时器的超时等待、解析器缓存的读锁、几份 host 和地址列表的复制，以及
去重用的集合。改动后成功的回答也缓存，但只在解析器给出的有效期内复用，不超过解析器缓存记录的过期时间，也不超过
原有的 60 秒上限；IP 字面量按客户端 TTL 60 秒处理。缓存条目带解析器的 cache token，`/dns/flush`、网络变化和
reload 换出解析器后，下一个数据报重新查询。解析器缓存过期、正在后台刷新时回答没有有效期，不缓存，与原来一样
每个数据报都重新查询。

同样条件下交替运行六轮，每轮每个目标三次，共 18 次，两组数值不重叠。下表是中位数：

| 目标 | 改动前用户态 | 改动后用户态 | 改动前 wall | 改动后 wall | 每个数据报的堆分配 |
|---|---:|---:|---:|---:|---|
| `ip` | 1225 ns | 943 ns | 11.32 µs | 10.85 µs | 14 次、2519 B → 5 次、161 B |
| `static_host` | 1314 ns | 949 ns | 11.40 µs | 10.86 µs | 14 次、2555 B → 5 次、167 B |

```bash
cargo bench --locked --features bench-internals --bench hotpath -- '^udp_direct_session/'
```

## SOCKS5 UDP 关联

一个 SOCKS5 `UDP ASSOCIATE` 关联的数据报由单个 worker 按到达顺序处理：解析目标、匹配规则、选出 UDP 会话，
再交给会话队列。多数出站协议的握手在会话任务里进行，打开会话本身很快。但 External 首次启动进程、Tailscale
和 WireGuard 建立会话，以及经 `underlying-proxy` 拨号的 SOCKS5 控制连接，都要在打开会话时等待网络或进程。
改动前 worker 原地等待这一步，同一关联里已建立会话的包都排在它后面，最长要等到握手失败或超时。

改动后会话在后台任务中打开，worker 继续处理其他包。同一会话在打开期间到达的包最多排队 16 个，打开完成后按
原顺序发出；队列满时丢弃新包。打开最长 30 秒，失败或超时时丢弃排队的包，下一个包重新打开。正在打开的会话
也计入每个关联 256 个会话的上限。打开期间如果该目标的路由已经改变，新会话不会再被引用，打开完成后直接回收，
与路由刷新时回收旧会话的行为一致。

回归测试让 SOCKS5 策略经一个只接收问候、不作应答的 TCP SOCKS5 代理拨号。改动前，同一关联里 DIRECT 目标的包
在 2 秒内收不到回包；改动后立即收到。规则匹配和落地策略解析仍在 worker 上进行，需要现场解析 DNS 的规则仍会让
后续包等待。

## 协议 AEAD

Shadowsocks 的 `aes-128-gcm`、`aes-256-gcm`、`chacha20-ietf-poly1305`、`2022-blake3-aes-128-gcm`
和 `2022-blake3-aes-256-gcm`，以及 `2022-blake3-chacha20-poly1305` 的 TCP，由 ring 加解密。ring 的
AES-GCM 与 ChaCha20-Poly1305 是汇编实现，吞吐不受 release 的 `opt-level="s"` 影响。ring 不提供
AES-192-GCM 和 XChaCha20-Poly1305，因此 `aes-192-gcm`、`xchacha20-ietf-poly1305` 以及
`2022-blake3-chacha20-poly1305` 的 UDP 仍使用 RustCrypto。TCP 每个方向和 2022 UDP 每个会话只展开
一次密钥，AEAD-2017 UDP 每个数据报用 HKDF-SHA1 派生一次子密钥。单元测试以 RustCrypto 作为独立
参照，在多个 nonce 计数器值上核对 ring 路径的密文和解密结果，并确认篡改后的密文被拒绝。

`hotpath` 的 `ss_tcp` 每次迭代加密或解密 64 个帧，负载为 1,024 或 16,383 字节；无后缀的 ID 是
AES-128-GCM，沿用原有名称以便门禁找到基线，`_chacha20` 后缀是 ChaCha20-Poly1305。`ss_udp` 每次
迭代处理一个 1,400 字节数据报：`seal_2017`/`open_2017` 为 AEAD-2017 `aes-128-gcm`，包含每个
数据报的子密钥派生；`seal_2022` 为 `2022-blake3-aes-128-gcm`。

本地对比使用 Apple M5 Max、aarch64 macOS、Rust 1.98.1，以及 release 的 `opt-level="s"`、fat LTO、
单 codegen unit，并保留行号表；改动前后的 `hotpath` 二进制交替各运行三轮，下表为吞吐（MiB/s）的
三轮中位数：

| Benchmark | 改动前 | 改动后 | 倍数 |
|---|---:|---:|---:|
| `ss_tcp/encrypt/1024` | 894.8 | 4,185.9 | 4.68 |
| `ss_tcp/decrypt/1024` | 893.5 | 4,395.2 | 4.92 |
| `ss_tcp/encrypt/16383` | 1,080.9 | 7,686.2 | 7.11 |
| `ss_tcp/decrypt/16383` | 956.2 | 6,762.7 | 7.07 |
| `ss_tcp/encrypt_chacha20/1024` | 370.9 | 1,250.8 | 3.37 |
| `ss_tcp/decrypt_chacha20/1024` | 374.9 | 1,111.6 | 2.96 |
| `ss_tcp/encrypt_chacha20/16383` | 582.6 | 2,040.9 | 3.50 |
| `ss_tcp/decrypt_chacha20/16383` | 576.4 | 1,959.6 | 3.40 |
| `ss_udp/seal_2017` | 670.7 | 2,116.5 | 3.16 |
| `ss_udp/open_2017` | 653.2 | 1,966.2 | 3.01 |
| `ss_udp/seal_2022` | 961.2 | 5,205.4 | 5.42 |

同一项三轮之间最多相差 17%（改动前的 `ss_udp/seal_2017`），远小于前后差距。两个二进制中未改动的
`vmess` 组作为对照，中位数相差不超过 1%。

VMess 的 AES-128-GCM 与 ChaCha20-Poly1305 数据帧，以及 AEAD 请求头和响应头中的 AES-128-GCM 字段，
同样由 ring 加解密；数据帧的密钥每个方向只展开一次。写入时长度前缀和明文放进同一个缓冲区后原地加密；
读取时原地解密，帧缓冲区直接成为明文块，不再为明文另行分配和复制。单元测试同样以 RustCrypto 为参照，
核对两种 cipher 的数据帧以及 AEAD 响应头的解码。

`vmess` 组每次迭代编码或解码 64 个帧，每帧 16,368 字节明文，加上 16 字节 tag 正好是 0x4000 字节；
`_chacha20` 后缀为 ChaCha20-Poly1305。在同一环境下，以只改了 Shadowsocks 的二进制作为改动前，交替各运行
三轮：

| Benchmark | 改动前 | 改动后 | 倍数 |
|---|---:|---:|---:|
| `vmess/encode` | 1,044.6 | 7,833.2 | 7.50 |
| `vmess/decode` | 1,005.0 | 5,889.0 | 5.86 |
| `vmess/encode_chacha20` | 589.8 | 2,073.1 | 3.52 |
| `vmess/decode_chacha20` | 580.1 | 1,903.1 | 3.28 |

同一项三轮之间最多相差 3.3%（改动后的 `vmess/decode`）。未改动的 `ss_tcp/encrypt/16383` 作为对照，
中位数相差 1%；改动前第一轮的该项为 3,754 MiB/s，是离群值，其余五个值都在 7,574–7,677 之间。

Snell v1 的 ChaCha20-Poly1305 与 v2–v6 的 AES-128-GCM 也由 ring 加解密，包括 v5 QUIC Proxy Mode
的首包封装。v4/v5 写入时，盐（仅首帧）、帧头、padding 和负载放进同一个缓冲区原地加密，每帧只写一次；
原先稳态每帧写两次，首帧写四次。读取时原地解密，帧缓冲区直接成为明文块。v6 的 record 结构不变，只替换
AEAD 实现。单元测试以 RustCrypto 为参照，核对 v1–v3 的加解密、v6 带 AAD 的 record、v4/v5 客户端帧，
以及带 padding 的服务端帧。

`snell` 组每次迭代经 `AsyncWrite` 写入或经 `AsyncRead` 读出 64 次 16,383 字节：`v4_*` 为 v4/v5 的
最大帧，不带 padding；`v6_*` 按 PSK 派生的 profile 把每次写入切成 record。以加入该组、尚未替换 AEAD
的二进制作为改动前，在同一环境下交替各运行三轮：

| Benchmark | 改动前 | 改动后 | 倍数 |
|---|---:|---:|---:|
| `snell/v4_encode` | 1,008.9 | 5,733.3 | 5.68 |
| `snell/v4_decode` | 1,003.7 | 5,949.5 | 5.93 |
| `snell/v6_encode` | 958.8 | 4,504.5 | 4.70 |
| `snell/v6_decode` | 1,002.4 | 5,545.8 | 5.53 |

同一项三轮之间最多相差 5.1%（改动前的 `snell/v4_decode`）。未改动的 `ss_tcp/encrypt/16383` 作为对照，
中位数相差 1%。

控制 API 的 `POST /spike/benchmarks/encryption` 同样用 ring 测量 AES-128-GCM、AES-256-GCM 和
ChaCha20-Poly1305，报告的是数据路径所用实现在当前机器上的吞吐。

## 构建依赖边界

默认构建保留完整产品能力。只部署核心代理且不使用 `[Script]` 和 jq body rewrite 时，可使用
`--no-default-features` 排除 QuickJS、jaq 及其传递依赖；配置使用被排除的能力时必须明确失败，不能静默
no-op。release workflow 仍构建默认 feature，最小构建不改变官方发布物的能力合同。

依赖取舍遵循运行时职责，而不是只按 crate 数量判断：

| 依赖面 | 结论 | 依据 |
|--------|------|------|
| SSH 密码学 | 移除 DSA，保留 RSA 和上游固定启用的 P-256/P-384/P-521 | 运行时 KEX 优先 ML-KEM-768 + X25519 混合，回退 Curve25519，reference key 为 Ed25519；DSA 没有实现或 interop 需求。三条 NIST 曲线是 SSH 库的非可选依赖，单独裁剪需要长期维护 fork；RSA 仍用于现有 OpenSSH 私钥认证 |
| jaq / jiff | 默认保留，最小构建整体排除 | `jaq-std::funs()` 只有 format/log/math/regex/time 全部启用时才提供；直接关闭 time 会同时丢失已支持的 native jq 函数。最小构建通过排除完整 jq 能力安全移除 `jiff` |
| QuickJS | 默认保留，最小构建整体排除 | JavaScript runtime 是已经接线的可选扩展能力。单独替换引擎没有明确收益；feature 边界可以在不改变默认行为的前提下跳过 C runtime 构建 |
| reqwest blocking | 只留在 client | blocking transport 在独立的 `spike-control-client` package 中，core 不再依赖它，库和 FFI 的依赖图不含 blocking feature。CLI 直接使用该 client，并继续复用现有 TLS/HTTP 栈，不引入第二套实现 |
| regex / fancy-regex | 两者均保留 | `regex` 用于 router、URL/header/body rewrite 等线性时间热路径；`fancy-regex` 只用于需要 look-around 的 policy filter/priority。两者共享 `regex-automata`/`regex-syntax`，把热路径改成回溯引擎会损害性能和错误模型；Unicode feature 也由 fancy 侧统一启用，单改一侧没有构建收益，双侧关闭则破坏 `\\x{...}` 与 Unicode Profile 模式 |

2026-09-03 在同一台 arm64 macOS 主机、Rust 1.98.0、互相独立的冷 `CARGO_TARGET_DIR` 下，使用正式
release profile 测得：

| 构建 | wall time | user CPU | stripped binary | normal dependency entries |
|------|-----------|----------|-----------------|---------------------------|
| 默认 feature | 159.20 s | 383.86 s | 14,927,856 bytes | 489 |
| `--no-default-features` | 124.47 s | 270.07 s | 13,278,464 bytes | 468 |

最小构建在这一轮减少 21 个 normal dependency entry、约 29.6% user CPU 和 11.0% 二进制大小；墙钟
减少约 21.8%。timings 中 QuickJS C build script 为 13.8 秒，`jiff` 为 8.7 秒，说明两条 feature
边界确实覆盖了可观成本。机器上仍有其他进程，因此这些 wall time 只用于本轮同机判断，不能作为 CI
阈值或跨机器承诺。

DSA 调整另用相邻冷构建比较：wall time 从 135.37 秒变为 132.70 秒，二进制从 14,944,416 bytes
变为 14,927,856 bytes。时间差处于冷构建噪声范围，价值主要是删除未使用的 legacy algorithm 和缩小
供应链面，而不是显著提速。

## Embedded UI 刷新与大组渲染

`ui/tests/dashboard-cost-browser.mjs` 使用真实 Chromium、实际 Dashboard 源码及本机合成 HTTP/SSE
服务，比较 500/2000 成员组。时钟只控制刷新窗口；主线程耗时取 CDP `TaskDuration`，不是被模拟的
`performance.now()`。这是开发构建中的客户端回归测量，不代表 Linux 网关吞吐、生产构建耗时或
跨硬件性能承诺。测试不连接已有 Core，不修改浏览器代理或真实 Profile。

在 `ui/` 目录执行：

```bash
npm run browser:cost
UI_BASELINE_REF=bda01b3 npm run browser:cost
```

基线模式从 Git 读取 Dashboard、group view、API helper 和 CSS，不修改工作区。当前版本对请求
上限、组组件执行次数和 DOM 数量作确定性断言；耗时仅输出供同机比较，不设易受负载影响的 CI 阈值。
`UI_COST_ARTIFACT_DIR` 可指定截图和 JSON 结果的输出目录。

2026-09-11 的同机串行样本，五次 metrics 更新窗口：

| 成员数 | 折叠成员 DOM（前 → 后） | 组组件执行次数（前 → 后） | 主线程任务耗时（前 → 后） |
| --- | --- | --- | --- |
| 500 | 500 → 0 | 5 → 0 | 204 ms → 13 ms |
| 2000 | 2000 → 0 | 5 → 0 | 635 ms → 12 ms |

两版的 Profiler commit 回调均为 5 次；优化隔离了组组件的执行，并不是让整个 React root 停止提交。
组成员元数据建立名称 Map，搜索成员用 Set，折叠体不创建成员行。展开、搜索、键盘选择和配置顺序
仍由现有状态与 Core 返回数据驱动；未引入可改变成员顺序的虚拟列表。

同一慢 API 样本中，组请求最多在途数从 2 降为 1，metrics 从 3 降为 1；五个测速进度事件引起的
全量刷新从 5 次降为 0。全量和组切片共享单连接刷新队列，等待期间的失效通知合并为一次补读；
全量请求优先于组切片，切换连接不等待旧连接。必需请求失败会取消并等待同批读请求结束。
metrics 独立轮询，完成后可见页面间隔 1 秒、隐藏页面间隔 10 秒，前台恢复时立即刷新；隐藏页面
跳过非必要的全量 watchdog。任务恢复与任务轮询仍独立运行，不把页面隐藏视为取消任务。

## Two-million-entry local rule resources

2026-12-31，macOS / Apple M5 Max / 64 GiB，同机 release 串行样本，取三轮中位数。每种资源在独立进程中
生成临时文件，含 2,000,000 个唯一的 `mock-00000000.example.test` 格式域名；RULE-SET
每行另加 `DOMAIN,`。不下载、不启动监听器、不访问网络，结束后删除文件。

| 资源 | 文件字节 | 展开耗时 | 展开及路由构建总耗时 | 峰值 RSS | 末条命中 p50 / p99 | 未命中 p50 / p99 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| DOMAIN-SET | 54,000,000 | 660 ms | 1,102 ms | 1,637,187,584 bytes | 83 / 84 ns | 42 / 84 ns |
| RULE-SET | 68,000,000 | 600 ms | 1,037 ms | 1,605,238,784 bytes | 83 / 125 ns | 42 / 84 ns |

展开由 `spike-profile` 完成，release 对它使用 `opt-level=3`。相对 `opt-level="s"`，20 万条资源的
展开耗时减少约 8%，spike 二进制从 27,261,264 增加到 27,393,360 字节。

匹配各采样 10,000 次；时间包含时钟开销，不是网络吞吐或跨机器性能承诺。RSS 使用 macOS
`getrusage` 峰值，涵盖展开与索引构建；不含编译器，也不是整个运行时的稳态内存。

峰值超过 1 GiB：2M 个 `ExpandedRule` 的结构体占 432,000,000 字节，字符串正文及来源
占 536,000,039 字节（包含逐条复制的 origin/file 路径）；还有字符串分配、编译规则、匹配器
和哈希索引开销。本次只移除条数限制，没有重构这些表示。字节预算限制输入及展开文本，不能
当作进程 RSS 上限。根据实测 68 MB 最大源文件和 536 MB 展开文本，默认单资源预算取
128 MiB，聚合来源取 512 MiB，展开文本及来源取 1 GiB，为多个资源及较长路径保留余量；
这些预算仍会拒绝过大输入，不改变嵌套深度、文档数、冲突检查及事务回滚。

可复测（临时文件由测试生成）：

```bash
SPIKE_SET_BENCH_KIND=DOMAIN-SET cargo test -p spike-core --release --features bench-internals --lib \
  -- --ignored --exact runtime::router::bench::large_set_file_measurement --nocapture
SPIKE_SET_BENCH_KIND=RULE-SET cargo test -p spike-core --release --features bench-internals --lib \
  -- --ignored --exact runtime::router::bench::large_set_file_measurement --nocapture
cargo test -p spike-profile --release --lib \
  -- --ignored --exact profile::ruleset::tests::large_resources_have_no_entry_count_limit
```

最后一项分别验证 1,000,001 个有效成员的编辑器解析与展开；普通 CI 运行注入的小字节预算
及资源类型边界测试，百万条测试为显式 release 验证，避免放大常规并行测试的峰值内存。
