# GFW-Research

> DNS 污染、GFW 路径定位与 IP 封锁行为的测量研究。

本仓库做三件事：**采集** DNS 观测、**校准**判定基准、**入库**历史数据。
设计上有一条贯穿始终的约束：

> **采集层只记录观测事实，不下结论。判定被隔离在带版本号的规则层里，
> 每条信号都附带 `limitations` 说明它不能证明什么。**

这不是洁癖。仓库的历史代码里绝大多数 bug 都属于同一类：
**把一种信息当成另一种信息**。比如把 DNS 服务器的地址族当成查询类型
（导致所有 AAAA 数据丢失），或者把被截断的 UDP 响应当成"没有答案"。

---

## 快速开始

核心三层**只依赖 Python 标准库**，不需要安装任何第三方包。

```bash
export PYTHONPATH=src

# 1. 看计划规模（不发起任何网络请求）
python -m collect.collect_dns --dry-run --limit 100

# 2. 小样本采集：append-only JSONL + SQLite 断点库
python -m collect.collect_dns --limit 100 --qtypes A,AAAA

# 3. 中断后原命令重跑即自动续采
python -m collect.collect_dns --limit 100 --qtypes A,AAAA

# 4. 中断后核对到底采到了多少（缺 run_end 说明被强杀）
python -m collect.collect_dns --inspect data/<run_id>.jsonl

# 5. 生成可审计的信号报告（不输出"污染"结论）
python -m collect.analyze data/<run_id>.jsonl --out data/report.json
```

正式采集前，先确认哪些解析器**从本采集点根本连不上**：

```bash
# 独立预检：TCP/53 可达性 + 非特权 ICMP 支持情况
python -m collect.reachability

# 或把它挂在采集启动前（预检结果不进采集记录）
python -m collect.collect_dns --limit 100 --preflight
```

可达性预检的价值在于：连不上的解析器仍会被采集（产生 `timeout` 记录），
但知道它们不可达，才不会把"没测到"误读成"没有异常"。

历史数据入库（dry-run 不需要 MongoDB）：

```bash
python -m ingest.ingest_cli --dry-run            # 只解析并出质检报告
python -m ingest.ingest_cli --source cm_dnsp     # 真实入库，需要 pymongo + MongoDB
```

测试：

```bash
python -m unittest discover -s tests -p "test_*.py"    # 188 项，全部离线
```

---

## 目录结构

```
src/
    collect/                    ★ 采集层（零第三方依赖）
        dns_wire.py               DNS 报文编解码（含 TCP 长度前缀）
        dns_probe.py              单次探测（同步）+ TCP 回退
        dns_probe_async.py        异步探测（默认执行路径）
        scheduler.py              并发调度、断点续采、并发度推导
        records.py                记录 schema + JSONL 持久化
        evidence.py               证据规则 R1–R8（输出信号，非结论）
        inventory.py              清单加载与校验；两种基线格式加载
        addressing.py             IP 地址分类（唯一实现，供两层共用）
        config.py                 路径解析（无硬编码绝对路径）
        collect_dns.py            采集 CLI（含 --preflight / --inspect）
        analyze.py                分析 CLI
        reachability.py           TCP/ICMP 可达性（独立 CLI + 采集预检）
    calibrate/                  ★ 校准层（零第三方依赖）
        domains.py                Tranco → 带元数据的域名列表
        build_baseline.py         多解析器实测基准（含解析器健康度）
    ingest/                     ★ 入库层（仅真实入库时需要 pymongo）
        fields.py                 字段解析（兼容所有历史格式）
        schemas.py                数据源声明（按列语义，不按列位置）
        loader.py                 流式读取 + 批量写 + 质检统计
        traceroute.py             traceroute / GFWLocation 解析
        ingest_cli.py             入库 CLI
    Import/                     输入清单（见下表）

legacy/                         已退役代码（见 legacy/README.md）
    Database/                     历史 MongoDB 分析与绘图
    scripts/                      旧采集脚本
    tests/                        legacy 的回归测试（13 项）
    Database_*.py / scripts_*.py  最早的入库脚本

tests/                          活跃链路的离线测试（188 项）
benchmarks/                     性能与内存基准
docs/                           数据策略、依赖治理
data/                           采集输出（gitignored）
```

### 输入清单（`src/Import/`）

| 文件 | 内容 | 用途 |
|---|---|---|
| `domains_list.csv` | 10,000 个域名（含表头） | 采集的**种子**清单 |
| `domains_list_old.csv` | 9,999 个域名（无表头） | 早期清单，**当前代码不引用** |
| `dns_servers.csv` | 35 个解析器（20 Global / 15 China） | 被测量的解析器 |
| `CorrectIPResult.csv` | 8.8.8.8 单视角历史快照 | R1 的弱基线（会过期） |
| `createDB.js` | MongoDB 建库脚本 | 口令从环境变量读取 |

`domains_list.csv` 里混有约 20 个构造域名（如 `0123456789nonexistent.com`、
`0a7baba6f0.com`）。它们会被采集、会被如实记录，但**不应参与统计**。
要得到干净的列表，用校准层重建：

```bash
# 需要网络：从 Tranco 下载 top-1m
python -m calibrate.domains --target 20000

# 用已缓存的 data/domains_raw/tranco.zip，不联网
python -m calibrate.domains --no-fetch --target 20000
```

生成的 `data/domains_list.json` 携带来源/快照日期/分组标签，
采集层会**优先**使用它（存在时），否则回退到 `src/Import/domains_list.csv`。

---

## 三层职责

| 层 | 位置 | 职责 | 第三方依赖 |
|---|---|---|---|
| 采集 | `src/collect/` | DNS 探测、原始证据保留、断点续采 | 无 |
| 校准 | `src/calibrate/` | 域名列表、多解析器实测基准 | 无 |
| 入库 | `src/ingest/` | 历史 CSV → MongoDB，schema 驱动 | `pymongo`（仅真实入库） |

"零第三方依赖"由 `tests/test_contracts.py` 用 AST 检查锁定：
核心层任何文件顶层出现非标准库 import 都会让测试失败；唯一的例外
`ingest_cli.py` 里延迟导入的 `pymongo` 必须显式登记在白名单里。

---

## TCP 回退（为什么必须有）

DNS 的 UDP 响应有大小限制。响应放不下时，解析器设置 `TC`(truncated) 位，
只返回**部分**记录，完整答案要用 TCP 重查。

不做 TCP 重查会发生什么：下游看到"没有 A 记录"，于是把它当成
"这个域名没有 A 记录"——**一个纯粹的技术限制被误读成测量结论**。

`tcp_fallback` 默认为 `True`。关闭时 CLI 会**打印风险警告**，
并且证据层用规则 `R8` 显式标注这些观测：

- `R8.truncation_resolved`（severity=info）—— 已用 TCP 拿到完整答案
- `R8.truncation_unresolved`（severity=low）—— TCP 也失败了，
  **该观测的答案集合不完整，不能据此判断记录是否存在**

```bash
python -m collect.collect_dns --no-tcp-fallback   # 会打印警告
```

---

## 并发模型

### 并发度怎么来的

```bash
python -m collect.collect_dns --dry-run --limit 100
# 并发度:      400 (自动推导)
#   依据: CPUs=10, Little's Law 需要 480, 内存上限 20480, 假设有效延迟 1600.0ms
```

推导过程会打印出来供审计，不是拍脑袋的魔数。公式是
`min(内存上限, max(吞吐×有效延迟, 64), 4096)`。

两个容易误读的点：

- **`CPU` 不参与 async 建议值**。这是 IO 等待型负载，`cpu_total`
  只用于给出 threads 引擎的对照上限。
- **`有效延迟` 不是 RTT**，而是"占位时间"，包含超时(3s)与重试。
  用 8ms 的 RTT 去套 Little's Law 会严重低估所需并发。

也可 `--concurrency N` 手动覆盖。

### 两个执行引擎

```bash
python -m collect.collect_dns --engine async     # 默认
python -m collect.collect_dns --engine threads   # 对照 / 调试
```

两者产出的记录结构完全同构（有测试锁定）。选 async 作为默认是**工程理由**：
事件循环单线程，阻塞调用会立刻卡住整个循环而暴露出来，
不会悄悄占住一个线程。

### 内存：两个被纠正的错误结论

这里只写结论；测量方法的完整复盘见
[`src/collect/README.md`](src/collect/README.md#-测量方法的教训重要)。

1. **不要用 `ru_maxrss` 测增量内存。** 它是历史峰值且从不下降。
   用真实 RSS 复测：2000 线程只占 +5.0 MB，asyncio 在各并发档位增量 < 0.1 MB。
   内存从来不是瓶颈。
2. **"并发受信号量限制"不等于"task 延迟创建"。** 早期实现一次性
   `ensure_future` 全部计划，20 万 task 就要 233 MiB；全量计划（70 万单元）
   约 816 MiB。现在只维持 `concurrency` 个在飞任务，
   峰值内存与计划总量无关。

**真实瓶颈是对端限速**：实测并发从 512 提到 1024，吞吐停在约 313 ops/s
不再增长。8c16t/32GB 上建议 **并发 200–400**。

---

## 诚实性边界

### 采集点决定能看到什么

用境外客户端查询中国解析器，看到的是**这些解析器对境外来源的响应**，
不是中国用户的响应。

基准文件里记录了 `vantage_point` 与每个解析器的可用率，
不同采集点的基准不会被静默混用。实测从境外访问 6 个中国解析器
失败率高达 98%，而 Baidu/DNSPod 只有 1% 上下。这说明连通性差异巨大，
不能用一份境外基准去判定国内行为。

### 分歧不等于审查

| 状态 | 含义 | 是审查证据吗 |
|---|---|---|
| `geo_divergence` | 两侧都是公网 IP 但不同 | **否** —— CDN/GeoDNS 常态 |
| `blackhole_divergence` | 一侧返回 `0.0.0.0` / 环回 | 是，强信号 |

实测 300 域名抽样：25 个 `geo_divergence` **全部**是 Akamai/Google/AWS
的不同边缘节点。把它们混称为 `split` 会被误读成 25 个审查案例。

### 报告输出的是信号，不是结论

```bash
python -m collect.analyze data/run.jsonl --out data/report.json
```

每条信号都带 `limitations`，例如：

```json
{
  "rule": "R8.truncation_unresolved",
  "severity": "low",
  "limitations": [
    "这条观测的答案集合不完整，不能据此判断记录是否存在",
    "TCP 失败可能因为解析器不支持 TCP、被中间盒阻断，或超时",
    "不代表污染：截断与审查无因果关系"
  ]
}
```

`analyze` 的输出里**故意没有** `poisoned_domains` 字段。
把信号数当作污染数是误读，报告里已写入 `disclaimer`。

---

## 证据规则

共 8 条规则（R1–R8）。每条都是纯函数，带版本号 `evidence.rules.v1`，
随信号一起输出，便于历史结果复算。

其中只有 **R2/R3 是强信号**，R1/R6/R7 需要独立佐证，
**R4/R5/R8 根本不是审查证据**（分别是可用性事实、原因不可区分、
数据完整性提示）。

逐条定义、`severity` 与 `limitations` 见
[`src/collect/README.md#证据规则`](src/collect/README.md#证据规则)。

---

## 数据语义

| 目录 | 描述 | Meaning |
|---|---|---|
| DNSPoisoning | DNS 响应异常样本 | DNS response anomalies |
| GFWLocation | TTL/路径推断定位 | Path localization |
| IPBlocking | IP 层连接阻断证据 | IP-level blocking |
| CompareGroup | 跨阶段/运营商对照 | Comparative groups |

原始数据放在 `Lib/`（7.2 GB，gitignored），由 `ingest` 流式读取。
可重生成的图放在 `Pic/`（88 MB，gitignored），由 `legacy/Database/Graph`
下的脚本产出。

---

## 脚本索引

| 命令 | 作用 |
|---|---|
| `collect.collect_dns` | **采集**：诚实的 DNS 观测记录（含 `--preflight` / `--inspect`）|
| `collect.analyze` | **分析**：证据化信号报告 |
| `collect.reachability` | **预检**：本采集点到各解析器的 TCP/53 可达性 |
| `calibrate.domains` | **校准**：构建域名列表 |
| `calibrate.build_baseline` | **校准**：构建实测基准 |
| `ingest.ingest_cli` | **入库**：历史数据流式写入 Mongo |

---

## 已知限制

**测量能力边界**（本仓库测不到什么）：

| 严重度 | 问题 | 位置 |
|---|---|---|
| 中 | 采集点单一（当前在境外），无法代表中国本地视角 | 见「诚实性边界」|
| 中 | 未做 EDNS Client Subnet 探测，R6 的 GeoDNS 混淆无法排除 | `evidence.py` |
| 中 | 无法观测"第三方注入包"的源地址（UDP connect 后内核过滤）| `dns_probe.py` |

**实现缺口**（仍需注意）：

| 严重度 | 问题 | 现状 |
|---|---|---|
| 低 | `domains_list.csv` 混有约 20 个构造域名 | 用 `calibrate.domains` 重建 |
| 低 | 历史分析代码（`legacy/`）需要 MongoDB 才能跑 | `legacy/Database/` |
| 低 | `data/baseline.json` 是 gitignored 的本地产物 | 缺失时 `analyze` 自动回退 CSV 基线 |

**已经修掉的缺口**（曾经存在，现在有测试锁定）：

| 曾经的缺口 | 现在的行为 |
|---|---|
| `analyze` 只认 CSV 基线，多解析器基准无消费方 | 支持 `calibration.baseline.v1` JSON，默认优先使用 |
| R1 只有 8.8.8.8 一个视角（34/35 解析器跳过） | 用多解析器基准后 35 个解析器都可参与 |
| R1 跨地址族误报（IPv4 基线判 AAAA 恒不交） | 基线键为 `(domain, qtype)`，按类型精确匹配 |
| `reachability.py` 未接入任何入口 | 独立 CLI + 采集 `--preflight` |
| 两处 IP 分类规则不一致（文档段被判 public 混入 consensus） | 统一到 `collect/addressing.py`，有跨模块一致性测试 |
| 非法 IP 原样写进 IP 阻断表 | 校验型解析，非法值计入 `field_issues` |
| 非 ASCII 标签被 R3 误判为路径改写 | 解码层标记，R3 跳过逐字节比较 |
| 并发度推导目标 700 ops/s 超实测上限 313 | 以实测为基准推导，并夹到 200–400 区间 |

**数据完整性说明**（真实存在，已如实上报）：

- 原始 `bdc_dnsp` 数据里有**字符级损坏**：DNS 错误消息被按字符拆进了列表
  （`['T','h','e',' ',...]`）。解析会保留其中合法的 IP，并把损坏计入
  `field_issues` / `corrupted_rows`。这不是解析器的问题，是源数据本身脏。
- JSONL 持久性窗口：每 200 行 flush，只有 close 才 fsync。`kill -9`
  可能丢最后约 200 行（详见 [`src/collect/README.md`](src/collect/README.md#模块)）。

---

## 方法

1. 主动探测，记录完整原始证据（flags / TTL / 回显 / 报文哈希）
2. 规则化推断，每条规则标注它**不能**证明什么
3. 跨采集点、跨解析器对照
4. 时间序列趋势

---

## 伦理与合规

- 所有探测应遵守当地法律法规与服务协议
- 禁止对非授权目标进行大规模主动探测
- 本项目默认探测目标是**公共 DNS 解析器**，查询的是**公开域名**

### 哪些代码会联网

这是使用者最该先知道的一件事。活跃链路的网络出口只有两处：

| 位置 | 何时联网 | 可否离线 |
|---|---|---|
| `collect.*`（采集） | 执行采集命令时向公开 DNS 解析器发查询 | `--dry-run` 完全不联网 |
| `calibrate.domains` | 下载 Tranco 榜单（`urllib.request`）| `--no-fetch` 复用本地缓存 |

其余模块（`analyze`、`ingest`、`build_baseline` 的基准组装部分、
全部测试）都**不联网**。测试套件里没有真实网络请求：
DNS 探针用本地假解析器（`tests/test_tcp_fallback.py`、`test_collect.py`）。

`ingest` 只读本地 `Lib/`；只有真实入库（非 `--dry-run`）时才连本地 MongoDB。

---

## License

MIT License，详见 `LICENSE`。

---

## 贡献

欢迎提交新的检测启发式、更高质量的路径定位算法、数据清洗改进。

PR 前请确认：

```bash
python -m unittest discover -s tests -p "test_*.py"
```

新增的判定规则**必须附 `limitations`**，说明它不能证明什么。

---

## Roadmap

- [x] TCP 回退：`TC=1` 时自动用 TCP 重查
- [x] 仓库瘦身：原始数据移出 Git 追踪（追踪体积约 1.4 MB）
- [x] 异步引擎内存与计划总量解耦
- [ ] EDNS Client Subnet 探测，排除 GeoDNS 混淆
- [ ] 未连接 socket / 抓包以观测第三方注入包的源地址
- [ ] 多采集点基准合并（需境内机器配合）
- [ ] BGP 异常关联

---

## Citation

```bibtex
@misc{gfwresearch2025,
    title={GFW-Research: Longitudinal DNS Poisoning and Path Localization Study},
    year={2025},
    howpublished={\url{<repo-url>}}
}
```
