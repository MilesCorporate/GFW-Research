# GFW-Research

> EN: Research on DNS poisoning, Great Firewall (GFW) path localization, and IP
> blocking behavior across Chinese network operators. Includes measurement
> collection, data ingestion, baseline calibration, and visualization.
>
> 中文: 聚焦中国运营商环境下的 DNS 污染、GFW 路径定位与 IP 封锁行为分析，
> 包含采集、入库、基准校准与可视化。

---

## 这个项目现在怎么做测量

核心原则：**采集层只记录观测事实，不下结论。** 判定被隔离在带版本号的规则层里，
每条信号都附带 `limitations` 说明它**不能**证明什么。

这条原则不是洁癖。回看这个仓库的历史代码，绝大多数 bug 都属于同一类：
**把一种信息当成另一种信息**。例如用 DNS 服务器的地址族当作查询类型
（导致所有 AAAA 数据丢失），或者把被截断的 UDP 响应当作"没有答案"。

### 三层结构

```
采集 (collect)  →  入库 (ingest)  →  分析/校准 (calibrate + Database)
   记录观测          结构化历史数据        建立基准、产出信号
```

| 层 | 位置 | 职责 | 依赖 |
|---|---|---|---|
| 采集 | `src/collect/` | DNS 探测、原始证据保留、断点续采 | 仅标准库 |
| 校准 | `src/calibrate/` | 域名列表、多解析器实测基准 | 仅标准库 |
| 入库 | `src/ingest/` | 历史 CSV → MongoDB，schema 驱动 | pymongo（仅入库时需要）|

---

## 🗂 目录结构

```
src/
    collect/                  # ★ 采集层（仅标准库）
        dns_wire.py             DNS 报文编解码（含 TCP 帧）
        dns_probe.py            单次探测（同步）+ TCP 回退
        dns_probe_async.py      异步探测（默认执行路径）
        reachability.py         跨平台 TCP/ICMP 可达性
        inventory.py            清单加载与校验（CSV / JSON）
        records.py              记录 schema + JSONL 持久化
        scheduler.py            并发调度 + 断点续采 + 并发度推导
        evidence.py             证据规则 R1–R8（输出信号，非结论）
        collect_dns.py          采集 CLI
        analyze.py              分析 CLI
    calibrate/                # ★ 校准层
        domains.py              域名列表（Tranco → JSON，带元数据/分组）
        build_baseline.py       多解析器实测基准（含解析器健康度）
    ingest/                   # ★ 入库层
        fields.py               字段解析（兼容所有历史格式）
        schemas.py              数据源声明
        loader.py               流式读取 + 批量写 + 统计
        traceroute.py           traceroute 文本/JSON 解析
        ingest_cli.py           入库 CLI
    Database/                 # 历史分析模块（聚合/绘图已优化）
        Graph/aggregate.py      单次扫描替代重复全表扫描
        Graph/DNSPoisoningPlot.py
        Graph/GFWLocationPlot.py
    Import/                   # 输入清单
        domains_list.json       ★ 2 万域名，Tranco 构建，带元数据
        dns_servers.csv         35 个解析器（20 Global / 15 China）
    scripts/                  # 历史脚本（部分已被 ingest 取代）
legacy/                       # 已退役代码（保留用于追溯 bug 成因）
docs/DATA_POLICY.md           # 仓库体积与数据分发策略
tests/                        # 离线测试（不联网、不依赖大数据）
benchmarks/                   # 性能基准（含内存测量工具 memprobe.py）
data/                         # 采集输出（gitignored）
```

---

## 📦 依赖

**核心三层（`collect` / `calibrate` / `ingest`）只依赖 Python 标准库**，
不需要安装任何第三方包：

```bash
export PYTHONPATH=src
python -m collect.collect_dns --dry-run --limit 10   # 直接可跑
```

这一点已用零依赖的纯净 venv 实测验证（17 个核心模块全部可导入）。

第三方依赖只服务于**历史数据分析与绘图**：

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

依赖清单由 `pip-compile` 从 `requirements.in` 生成，当前
**已知漏洞数为 0**。维护方法与升级验证流程见
[`docs/DEPENDENCIES.md`](docs/DEPENDENCIES.md)。

---

## ▶️ Quick Start

### 采集

```bash
export PYTHONPATH=src

# 1. 先看计划规模（不发起任何网络请求）
python -m collect.collect_dns --dry-run --limit 100

# 2. 小样本采集 —— 写入 append-only JSONL + 断点库
#    并发度默认按机器自动推导（8c16t/32GB → 约 280）
python -m collect.collect_dns --limit 100 --qtypes A,AAAA

# 3. 中断后原命令重跑即自动续采（断点库 data/progress.sqlite）
python -m collect.collect_dns --limit 100 --qtypes A,AAAA

# 4. 生成可审计的信号报告（不输出"污染"结论）
python -m collect.analyze data/<run_id>.jsonl --out data/report.json
```

### 校准基准（判定"异常"的前提）

没有基准就说"这个答案是异常的"，等于没有尺子就报长度。

```bash
# 重建域名列表（Tranco → JSON，2 万域名）
python -m calibrate.domains --target 20000

# 从当前采集点实测构建基准
python -m calibrate.build_baseline --sample 300 --out data/baseline.json
```

基准里会记录**采集点位置**、**每个解析器的可用率**、以及每条共识的
**质量等级**。这些不是装饰 —— 实测从境外访问某些中国解析器失败率高达 98%，
不记录这一点就会把"没测到"当成"没有异常"。

### 历史数据入库

```bash
# 先验证解析，不连数据库
python -m ingest.ingest_cli --dry-run

# 真实入库（需 pymongo + MongoDB）
python -m ingest.ingest_cli
```

### 测试

```bash
python3 -m unittest discover -s tests -p "test_*.py"
```

全部离线：不联网、不需要原始数据集。

---

## 🔑 TCP 回退（为什么必须有）

DNS 的 UDP 响应有大小限制。响应放不下时，解析器会设置 `TC`(truncated) 位，
只返回**部分**记录，完整答案要用 TCP 重查。

不做 TCP 重查会发生什么：下游看到"没有 A 记录"，于是把它当成
"这个域名没有 A 记录"——**一个纯粹的技术限制被误读成测量结论**。

实测（关闭 EDNS 强制触发截断，200 个域名）：

| 配置 | 截断触发 | 通过 TCP 修复 | 耗时 |
|---|---|---|---|
| `tcp_fallback=True`（默认） | 146 (73%) | 146 (100%) | 3.8s |
| `tcp_fallback=False` | — | — | 3.4s |

**73% 的域名答案会不完整**，代价只是 12% 的额外时间。

关闭方式（不推荐）：

```bash
python -m collect.collect_dns --no-tcp-fallback   # 会记录风险警告
```

证据层用规则 `R8` 显式标注截断：

- `R8.truncation_resolved`（severity=info）—— 已用 TCP 拿到完整答案
- `R8.truncation_unresolved`（severity=low）—— TCP 也失败了，
  **该观测的答案集合不完整，不能据此判断记录是否存在**

---

## ⚡ 并发模型

### 自动推导，不是拍脑袋的数字

```bash
python -m collect.collect_dns --dry-run --limit 100
# 并发度:      280 (自动推导)
#   依据: CPUs=16, Little's Law 需要 280, 内存允许 20480
# 执行引擎:    async
```

推导基于 Little's Law 与内存上限，过程会打印出来供审计。
也可 `--concurrency N` 手动覆盖。

### 两个执行引擎

```bash
python -m collect.collect_dns --engine async     # 默认
python -m collect.collect_dns --engine threads   # 对照 / 调试
```

实测（24,000 任务，并发 200，真实 DNS 查询）：

| 引擎 | 吞吐 | 内存增量 | 错误 |
|---|---|---|---|
| async | 764 ops/s | +25 MB | 0 |
| threads | 787 ops/s | +11 MB | 0 |

两者性能相当。**选 async 是工程理由，不是性能**：事件循环单线程，
阻塞调用会立刻卡住整个循环而暴露出来，不会悄悄占住一个线程。

### 真实瓶颈是对端限速

实测 3000 次真实查询，并发从 512 提到 1024，吞吐停在 313 ops/s
不再增长。**开更多并发不会更快**，只会增加被解析器限速或拉黑的风险。

8c16t/32GB 建议：**并发 200–400**。

### ⚠️ 关于内存测量的一条教训

开发过程中曾用 `resource.getrusage().ru_maxrss` 测内存，得出
"每线程 25–42MB、512 并发要 36GB"的结论，并据此决定架构。**这个结论是错的。**

`ru_maxrss` 是进程**历史峰值且从不下降**，且 macOS 的线程栈是惰性分配。
用真实 RSS 复测：

| 并发 | 线程内存 | asyncio 内存 |
|---|---|---|
| 256 | +0.0 MB | +0.0 MB |
| 512 | +0.4 MB | +0.0 MB |
| 2000 | +2.2 MB | +0.0 MB |

`benchmarks/memprobe.py` 提供了跨平台的正确实现，
`tests/test_concurrency.py` 把结论固化成了回归测试。

---

## ⚠️ 已知问题

### 已修复

| 原问题 | 位置 | 修复 |
|---|---|---|
| UDP 截断 (TC=1) 未重查，缺失答案被误读为"无记录" | `dns_probe.py` | TCP 回退 + 证据规则 R8 |
| IP 列用 `+` 拼接，解析 100% 失败 | 旧 `CSV_DB_*.py` | `src/ingest/`，830 万行零拒绝 |
| 把解析结果列当作 `dns_server` 列 | 同上 | schema 按列语义定位 |
| `record_type` 用 DNS 服务器地址族推导，AAAA 全丢 | `Error_Codes.py` | 退役（见 `legacy/`）|
| `error_code` 固定切片，截出 `'erying'` 等垃圾 | `error_code_dnspoisoning.py` | 退役（见 `legacy/`）|
| 域名列表混入 36 个构造域名、447 个已过时 | `domains_list.csv` | Tranco 重建为 JSON |
| 基准只有 8.8.8.8 单视角、无 AAAA、无时间戳 | `CorrectIPResult.csv` | `calibrate/` 多解析器实测基准 |
| 全量 `list` 驻留后逐条 `insert_one` | 旧 `CSV_DB_*.py` | 流式 + 批量，峰值 48MB |
| 同一集合按解析器重复全表扫描 36 遍 | `DNSPoisoningPlot.py` | 单次扫描，10.9x |
| `val is False` 对字符串恒为 False | `GFWLocationPlot.py` | `_to_bool()` |
| O(n²) 去重叠且赋值互相覆盖 | `GFWLocationPlot.py` | 空间网格，O(n) |
| `gc.collect()` 每 1000 条 | `Database_Table_Merge.py` | 每 100,000 条，915x |
| `max(CPU_CORES*2, 128)` 应为上限 | `Database_Table_Merge.py` | `min(CPU_CORES, 16)` |
| 硬编码 `/home/...`、`E:\...` 路径 | 多处 | 全部改为项目根相对定位 |
| 依赖存在 126 个已知漏洞（含 6 critical） | `requirements.txt` | 升级至 0 漏洞，见 [`docs/DEPENDENCIES.md`](docs/DEPENDENCIES.md) |
| `dnspython` 声明为依赖但代码从未使用 | `requirements.in` | 移除直接声明（仍作 pymongo 传递依赖）|

### 仍存在

| 严重度 | 问题 | 位置 |
|---|---|---|
| — | ~~仓库追踪 2.2 GB 原始数据~~ | 已解决：降至 1.4 MB，见 [`docs/DATA_POLICY.md`](docs/DATA_POLICY.md) |
| 中 | `scapy`/`tracert` 探测仅 Windows 可用 | `scripts/GFW_Location_IPBlocking.py` |
| 中 | 部分历史脚本仍依赖 MongoDB 才能跑 | `Database/`、`scripts/` |
| 低 | 采集点单一（当前在新加坡），无法代表中国本地视角 | 见下方「诚实性边界」|

---

## 🧪 诚实性边界

### 采集点决定能看到什么

当前基准在**新加坡**（AS16509）构建。这带来一个必须写明的限制：

> 用境外客户端查询中国解析器，看到的是**这些解析器对境外来源的响应**，
> 不是中国用户看到的响应。

实测证据：6 个中国解析器从新加坡访问失败率 98%，
而 Baidu/DNSPod 只有 0.3–0.5%。这说明连通性差异巨大，
不能用一份境外基准去判定国内行为。

基准文件里记录了 `vantage_point`，不同采集点的基准不会被静默混用。

### 分歧不等于审查

`split` / 分歧有两种性质完全不同：

| 状态 | 含义 | 是审查证据吗 |
|---|---|---|
| `geo_divergence` | 两侧都是公网 IP 但不同 | **否** —— CDN/GeoDNS 常态 |
| `blackhole_divergence` | 一侧返回 `0.0.0.0` / 环回 | 是，强信号 |

实测 300 域名抽样：25 个 `geo_divergence` **全部**是 Akamai/Google/AWS
的不同边缘节点，**没有一个**是审查。把它们混称为 `split`
会被误读成 25 个审查案例。

### 报告输出的是信号，不是结论

```bash
python -m collect.analyze data/run.jsonl --out data/report.json
```

每条信号都带 `limitations` 字段，例如：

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

---

## 🛠 脚本索引

| 命令 | 作用 |
|---|---|
| `collect.collect_dns` | **采集**：诚实的 DNS 观测记录 |
| `collect.analyze` | **分析**：证据化信号报告 |
| `calibrate.domains` | **校准**：构建域名列表 |
| `calibrate.build_baseline` | **校准**：构建实测基准 |
| `ingest.ingest_cli` | **入库**：历史数据流式写入 Mongo |

---

## 📊 数据语义

| 目录 | 描述 | Meaning |
|---|---|---|
| DNSPoisoning | DNS 响应异常样本 | DNS response anomalies |
| GFWLocation | TTL/路径推断定位 | Path localization |
| IPBlocking | IP 层连接阻断证据 | IP-level blocking |
| CompareGroup | 跨阶段/运营商对照 | Comparative groups |

---

## 🧬 方法

1. 主动探测，记录完整原始证据（flags / TTL / 回显 / 报文哈希）
2. 规则化推断，每条规则标注它**不能**证明什么
3. 跨采集点、跨解析器对照
4. 时间序列趋势

---

## 🔒 伦理与合规

- 所有探测应遵守当地法律法规与服务协议
- 禁止对非授权目标进行大规模主动探测
- 本项目默认探测目标是**公共 DNS 解析器**，查询的是**公开域名**

---

## 📄 License

MIT License，详见 `LICENSE`。

---

## 🤝 贡献

欢迎提交：

- 新的检测启发式（**请附 `limitations`，说明它不能证明什么**）
- 更高质量的路径定位算法
- 数据清洗改进

PR 前请确认：

```bash
python3 -m unittest discover -s tests -p "test_*.py"
```

---

## 🗺 Roadmap

- [x] TCP 回退：`TC=1` 时自动用 TCP 重查
- [ ] 未连接 socket / 抓包以观测第三方注入包的源地址
- [ ] EDNS Client Subnet 探测，排除 GeoDNS 混淆
- [ ] 多采集点基准合并（需境内机器配合）
- [x] 仓库瘦身：原始数据移出 Git 历史（2.2 GB → 1.4 MB）
- [x] 依赖安全：126 个漏洞 → 0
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
