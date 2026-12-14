# 采集层 (src/collect)

本目录是**诚实的网络测量采集层**。目标不是"证明存在污染"，而是：
**完整、可复现、可审计地记录网络实际返回了什么**，并把"我不知道"显式写进产物。

## 为什么重写

原 `legacy/scripts/` 与 `legacy/Database/` 的采集链路存在会直接污染数据的问题：

| 问题 | 位置 | 后果 |
|---|---|---|
| IP 列用 `+` 拼接字符串 | `legacy/Database_DNSPoisoning_CSV_DB_AfterDomainChange_DNSP.py:62,98,129` | `"['1.2.3.4']['::1']"` 不是合法字面量，**100% 解析失败** |
| 把解析结果列当 `dns_server` | 同上 `:86-89`（`ast.literal_eval(row[2])`）| China-Telecom 的 `row[2]` 是 `china_result_ipv4`，产出假服务器名 |
| `record_type` 按 DNS 服务器地址族判定 | `legacy/scripts_Error_Codes.py:45` | 实测 25 个外发 DNS 全是 IPv4 → `record_type` 恒为 `A`，AAAA 全丢 |
| `error_code` 取 `answered` 后一个词 | `legacy/Database_Helper_error_code_dnspoisoning.py:25` | 截断成 `'erying'`/`'SERVFAI'`，代码里已在硬编码过滤这些垃圾值 |
| DNS 服务器清单取 `parts[0]` | `legacy/scripts/GFW_Location_IPBlocking.py` | 首列是 `Region`，把 `"Global"` 当服务器地址 |
| 域名清单不跳表头 | `legacy/scripts/compareGroup.py` | 把字面量 `"domain"` 当域名查询 |
| 异常被 `except: pass` 吞掉 | 多处 | 丢失的失败 = 丢失的数据，分母失真 |

## 设计原则

1. **采集与判定分离**
   `collect_dns` 只写观测记录，字段里**没有** `is_poisoned`。
   所有推断集中在 `evidence.py`，是带版本号的纯函数。

2. **不吞异常**
   每个失败都写成 `probe_error` 记录，附异常类型与消息。
   `run_end` 里有 `observations` / `errors` / `outcomes` 三个计数。

3. **保留原始证据**
   每条观测记录：事务 ID、线上 qname（0x20 随机化后）、
   请求/响应报文的 sha256、响应字节数、rcode、全部 flags、
   每条 RR 的 TTL、authority 段、EDNS 信息、耗时。

4. **可恢复（"至少一次"，不是"恰好一次"）**
   输出 append-only JSONL + SQLite 断点库。中断后用同一条命令续采。

   断点语义有两处必须说明清楚，否则会被误读成"绝不丢、绝不重":

   - **只有可复现的结论才会被跳过**（`response` / `nxdomain`）。
     超时、连接失败等瞬态结果虽然也会记入断点库（便于统计），
     但 `is_done()` 不认它们 —— 下次重跑仍会重新探测。
   - **断点键包含参数指纹**（timeout / retries / 0x20 / EDNS /
     tcp_fallback / qtypes）。改变这些参数后不会错误跳过旧单元。

   已知的持久性窗口：JSONL 每 200 行 `flush()` 一次（交给操作系统），
   **只有 `close()` 才 `fsync`**。因此 `kill -9` 可能丢失最后约 200 行，
   而这些行可能已经写进断点库。要完全避免，需要在每批 flush 后
   同步 fsync —— 代价是吞吐降到个位数，本项目不采用。

5. **可复现**
   `run_start` 落盘：输入清单的 sha256、**实际执行的**全部参数、
   采集点身份（hostname / platform / python / 本机地址）。

## 模块

```
config.py        路径解析（无硬编码绝对路径；字段全部可 init）
inventory.py     域名/解析器清单加载与校验；两种基线格式的加载
addressing.py    IP 地址分类（public/blackhole/loopback/private/reserved）
dns_wire.py      DNS 报文编解码（纯标准库）
dns_probe.py     单次探测（同步）+ TCP 回退
dns_probe_async.py  异步探测（默认执行路径）
reachability.py  TCP/ICMP 可达性探测（独立 CLI + 采集预检）
records.py       记录 schema 与 JSONL 持久化
scheduler.py     并发调度、断点续采、并发度推导
evidence.py      证据规则 R1–R8，输出信号而非结论
collect_dns.py   采集 CLI（含 --preflight / --inspect）
analyze.py       分析 CLI
```

## 用法

```bash
# 0. 环境（无需 dnspython / scapy，本层只用标准库）
export PYTHONPATH=src

# 1. 先看计划规模，不联网
python -m collect.collect_dns --dry-run --limit 100

# 2. 小样本试采（100 域名 × A/AAAA × 35 解析器 = 7000 个探测单元）
python -m collect.collect_dns --limit 100 --qtypes A,AAAA

# 3. 只测境内视角
python -m collect.collect_dns --region China --limit 500

# 4. 中断后原命令重跑即续采（进度存在 data/progress.sqlite）
python -m collect.collect_dns --limit 100 --qtypes A,AAAA

# 5. 中断后核对已落盘的数据（缺 run_end 说明被强杀）
python -m collect.collect_dns --inspect data/<run_id>.jsonl

# 6. 生成证据报告（默认用多解析器基准 data/baseline.json）
python -m collect.analyze data/<run_id>.jsonl --out data/report.json
```

### 采集前预检可达性

```bash
# 独立工具：每个解析器做一次 TCP/53 探测
python -m collect.reachability
python -m collect.reachability --json --out data/reachability.json

# 或挂在采集启动前（结果打印但不进采集记录）
python -m collect.collect_dns --limit 100 --preflight
```

为什么要单独做：连不上的解析器会产生 `timeout` 观测，而"没测到"与
"没有异常"是两件完全不同的事。预检给出的是**网络层事实**，
它与 DNS 响应语义不同，所以不混进采集记录。

## 采集层刻意**不做**的事

| 不做 | 原因 |
|---|---|
| 标记任何域名"被污染" | 单次观测无法排除缓存、anycast、CDN 轮换、瞬时丢包 |
| 把超时/`SERVFAIL` 当异常信号上报 | 它们是可用性事实，不是审查证据 |
| 用 `resolver.resolve()` 高层 API | 异常里丢掉了 flags/TTL/回显等全部证据 |
| 用 `ast.literal_eval` 解析 CSV 字段 | 这是脆弱约定，已多次导致整列数据失效 |
| 静默跳过解析失败的行 | 会让分母失真，且无法回答"为什么少了数据" |

## 证据规则

`evidence.py` 输出的是**信号**，每条带 `severity` / `confidence` /
`limitations`。`limitations` 是本层最重要的字段：它写明这条信号**不能**
证明什么。

| 规则 | 含义 | 是否污染证据 |
|---|---|---|
| R1 `answer_divergence` | 与历史基线答案完全不相交 | 弱（基线会过期） |
| R2 `non_public_answer` | 公共域名返回私有/保留地址 | 强，但企业内网可能合法 |
| R3 `response_integrity` | 响应未正确回显查询（id/qname/qtype/0x20） | 强；非 ASCII 域名降级为 medium |
| R4 `resolution_failure` | SERVFAIL/REFUSED/NXDOMAIN | **否**，可用性事实 |
| R5 `no_response` | 超时/网络错误 | **否**，原因不可区分 |
| R6 `cross_resolver_split` | 境内外视角答案分裂 | 中，CDN/GeoDNS 会产生同样模式 |
| R7 `temporal_instability` | 同一解析器答案随观测变化 | 弱，负载均衡会产生同样模式 |
| R8 `truncation_resolved` | 已用 TCP 拿到完整答案 | **否**，数据完整性提示 |
| R8 `truncation_unresolved` | TCP 也失败 / 未尝试回退，答案集合不完整 | **否**，不能据此判断记录是否存在 |

`analyze` 的输出里**故意没有** `poisoned_domains` 这个字段。
把信号数当作污染数是误读，报告里已写入 `disclaimer`。

## 已知限制

测量能力边界（这些是"本层测不到"的诚实声明）：

- **UDP connect 后内核会过滤非对端报文**，因此本层无法观测"第三方注入包"
  的源地址。要测需用未连接 socket 或抓包，尚未实现。
- **未做 EDNS Client Subnet 探测**，R6 的 GeoDNS 混淆无法排除。
- **采集点单一**：基准在境外构建时，`china_view` 反映的是"境外访问中国
  解析器看到的结果"，不等于中国用户的真实结果。

实现层面的已知缺口：

| 缺口 | 影响 | 现状 |
|---|---|---|
| `--no-tcp-fallback` 下 R8 只能报 unresolved | 无法区分"截断"与"答案本来就短" | 已在 R8 里显式标注 |
| 可达性数据不进入采集记录 | 采集 JSONL 里没有网络层可达性 | 由 `--preflight` / `collect.reachability` 单独产出 |

**R1 的基线来源很重要，但已不再是单点。** `analyze` 默认优先使用
`data/baseline.json`（`calibrate.build_baseline` 产出的多解析器实测基准，
覆盖 35 个解析器），只有当它不存在时才回退到 `CorrectIPResult.csv`
（8.8.8.8 单点、仅 IPv4）。

两种基线都会被转成 `{resolver_ip: {(domain, qtype): {ip, ...}}}`，
R1 按 `(domain, qtype)` 精确匹配 —— 没有该条目的观测直接跳过。
所以"没有信号"可能只是"没有基线"，不是"没有问题"。

## 并发与内存

### 并发度怎么来的

```bash
python -m collect.collect_dns --dry-run --limit 100
# 并发度:      400 (自动推导)
#   依据: CPUs=10, Little's Law 需要 480, 内存上限 20480, 假设有效延迟 1600.0ms
```

推导逻辑：

```
needed     = 有效吞吐 × 有效延迟          # Little's Law
suggested  = min(max(needed, 16), 400, 内存上限, 4096)
```

其中：

- **有效吞吐**默认 300 ops/s，且被实测上限 313 ops/s 钳制 ——
  早期默认写 700，比实测上限高一倍多，推导结果纯属虚构。
- **有效延迟**默认 1600ms。它包含 3s 超时与重试，不是 8ms 的 RTT。
- **上限 400** 是实测推荐区间的上界；超过它吞吐不再增长，
  只会增加被对端限速的风险。
- **内存下限**（`memory_budget_mb / 0.2MB`）可以把建议值压到下界以下，
  此时会标注 `below_recommended_range`。

权威来源是 `MEASURED_THROUGHPUT_CEILING_OPS` 与
`RECOMMENDED_CONCURRENCY_RANGE` 两个常量，都有注释说明出处。

- **CPU 不参与 async 建议值**：这是 IO 等待型负载，`cpu_total`
  只用于 threads 引擎的对照上限。
- **有效延迟不是 RTT**：它包含超时(3s)与重试。用 8ms 的 RTT
  去套 Little's Law 会严重低估所需并发。

### 两个执行引擎

```bash
python -m collect.collect_dns --engine async    # 默认
python -m collect.collect_dns --engine threads  # 对照/调试用
```

两者产出的记录结构完全同构（`tests/test_concurrency.py` 锁定）。

选 **async 作为默认**的理由是工程性的，不是性能：
- 事件循环单线程，无调度抖动，尾延迟更稳定
- fd 生命周期集中管理，便于将来做 socket 复用
- **阻塞调用会立刻卡住整个循环而暴露出来**，不会悄悄占住一个线程

### 真实瓶颈是对端限速

实测 3000 次真实查询，并发从 512 提到 1024，吞吐停在约 313 ops/s
不再增长 —— **开更多并发不会更快**，只会增加被解析器限速或拉黑的风险。

8c16t/32GB 建议：**并发 200–400**。

---

## ⚠️ 测量方法的教训（重要）

本项目在优化并发时曾得出两个**错误结论**，都已纠正并用测试锁定。

### 教训一：`ru_maxrss` 不能用来测内存增量

曾用 `resource.getrusage().ru_maxrss` 得出
"每线程 25–42MB、512 并发要 36GB"的结论，并差点据此改造架构。

`ru_maxrss` 是进程**历史峰值且从不下降**，多次测量互相污染；
macOS 的线程栈是**惰性分配**，未触及的栈页不计入 RSS。

用真实 RSS（`benchmarks/memprobe.py`）复测：

| 并发 | 线程内存增量 | asyncio 内存增量 |
|---|---|---|
| 256 | +0.0 MB | +0.1 MB |
| 512 | +0.4 MB | +0.1 MB |
| 1000 | +0.7 MB | +0.1 MB |
| 2000 | +5.0 MB | +0.1 MB |

**内存从来不是瓶颈。** 同一个错误还让人误判 `sock_connect` 泄漏 7.6GB
（真实是 +2MB）。

### 教训二：task 不是免费创建的

异步引擎早期把所有计划一次性 `ensure_future`，注释却声称
"内存与并发解耦"。实际上 task 对象按**计划数**分配：

| 计划数 | 待执行 task | 内存 |
|---|---|---|
| 50,000 | 50,002 | 58 MiB |
| 200,000 | 200,002 | 233 MiB |
| 700,000（全量） | 700,002 | ≈ 816 MiB |

现在只维持 `concurrency` 个在飞任务，完成一个补一个。
峰值内存与并发度成正比、与计划总量无关，由
`tests/test_contracts.py::TestAsyncEngineMemoryIsBounded` 锁定。

教训：**测增量内存必须读当前 RSS，不能用峰值指标；
而"并发受限"不等于"对象延迟创建"。**
