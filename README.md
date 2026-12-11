# GFW-Research

> EN: Research on DNS poisoning, Great Firewall (GFW) path localization, and IP blocking behavior across Chinese network operators. Includes data collection, parsing, statistical modeling, and visualization.
> 中文: 聚焦中国运营商环境下的 DNS 污染、GFW 路径定位与 IP 封锁行为分析，包含数据采集、解析、统计建模与可视化。

## 📌 Overview / 项目概览
- Longitudinal measurement (时间序列测量) across multiple periods (2024-09 → 2025-01)
- Multi-operator comparative datasets (多运营商对比：移动、电信、问题网络段等)
- Structured separation: before / after domain change (域名变更前后对照)
- Automatic generation of DNS poisoning indicators & path inference graphs
- Reproducible scripts for transforming raw CSV → aggregated metrics → plots

## 🗂 Directory Structure / 目录结构
```
Lib/
    AfterDomainChange/        # 域名变更后测量数据
        China-Mobile/           # 中国移动相关数据
        China-Telecom/          # 中国电信相关数据
        Problematic-Data/MSI/   # 问题样本与异常集
    BeforeDomainChange/       # 域名变更前测量数据
        CompareGroup/           # 对照分组 (DNSPoisoning/GFWLocation/IPBlocking)
    China-Mobile-DNSPoisoning/            # 汇总毒化样本
    China-Telecom-DNSPoisoning/
    ChinaMobile-DNSPoisoning-2025-January/
    ChinaMobile-DNSPoisoning-November/
    scripts/                  # 原始或辅助脚本
Pic/                        # 可视化输出 (时间/类型分层)
    2024-9/, 2024-11/, 2025-1/...  # 日期分组
src/
    collect/                  # ★ 采集层：诚实的观测采集（仅标准库）
        dns_wire.py             # DNS 报文编解码
        dns_probe.py            # 单次探测（保留全部原始证据）
        reachability.py         # 跨平台 TCP/ICMP 可达性
        inventory.py            # 清单加载与校验
        records.py              # 记录 schema + JSONL 持久化
        scheduler.py            # 并发调度 + 断点续采
        evidence.py             # 证据规则 R1–R7（输出信号，非结论）
        collect_dns.py          # 采集 CLI
        analyze.py              # 分析 CLI
    Database/                 # 历史结构化处理模块（有已知缺陷）
        DNSPoisoning/           # DNS 污染特征抽取
        GFWLocation/            # 路径与定位分析
        Graph/                  # 图构建逻辑
        Helper/                 # 工具/公共函数
    Import/                   # 输入清单 (domains_list / dns_servers / CorrectIPResult)
    scripts/                  # 历史采集脚本（有已知缺陷）
tests/                      # 离线测试（不联网）
data/                       # 采集输出 (JSONL + 断点库)
requirements.txt
LICENSE
README.md
```

## 🔑 Key Components / 关键组件
- **采集层**：只记录观测事实，保留 flags/TTL/回显/报文哈希等全部证据
- **证据层**：带版本号的纯函数规则，每条信号附带 `limitations`
- Data ingestion (CSV 解析) → normalization → enrichment (历史链路)
- Path localization correlation (路径推断相关性计算)
- Visualization pipeline (指标 → 图表输出 PNG)

## 📦 Dependencies / 依赖
Create a virtual environment first:
```bash
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\\Scripts\\activate
pip install -r requirements.txt
```
`requirements.txt` (示例依赖)：
- Python >= 3.8
- pandas
- matplotlib
- networkx
- (optional) seaborn, numpy, tqdm

## ▶️ Quick Start / 快速开始

本项目的采集层已完成重写，见 [`src/collect/README.md`](src/collect/README.md)。

```bash
# 采集层只依赖 Python 标准库，无需 dnspython / scapy
git clone <repo-url>
cd GFW-Research
export PYTHONPATH=src

# 1. 先看计划规模（不发起任何网络请求）
python -m collect.collect_dns --dry-run --limit 100

# 2. 小样本采集（写入 append-only JSONL + 断点库）
python -m collect.collect_dns --limit 100 --qtypes A,AAAA

# 3. 中断后原命令重跑即自动续采
python -m collect.collect_dns --limit 100 --qtypes A,AAAA

# 4. 生成可审计的证据报告（不输出"污染"结论）
python -m collect.analyze data/<run_id>.jsonl --out data/report.json
```

历史数据处理脚本（`src/Database/`、`src/scripts/`）保留但存在已知缺陷，
见下方「已知问题」。其输出不能直接用于结论。

离线测试：

```bash
python3 -m unittest discover -s tests -p "test_*.py"
```

### 旧脚本依赖（仅历史数据复现需要）

```bash
python -m venv .venv && source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## ⚠️ 已知问题 / Known Issues

采集层（`src/collect/`）已规避下列全部问题。旧脚本仍存在这些问题，
其历史产出在用于结论前需要复核：

| 严重度 | 问题 | 位置 |
|---|---|---|
| 致命 | IP 列字符串用 `+` 拼接，产物非法字面量，解析 100% 失败 | `CSV_DB_AfterDomainChange_DNSP.py` |
| 致命 | 把解析结果列当作 `dns_server` 列 | 同上 |
| 致命 | `record_type` 按 DNS 服务器地址族判定，AAAA 全丢 | `Error_Codes.py` |
| 致命 | `error_code` 截断成 `'erying'` 等垃圾值（代码里已有硬编码过滤） | `error_code_dnspoisoning.py` |
| 高 | DNS 清单取首列（实际是 `Region`），把 `"Global"` 当服务器 | `GFW_Location_IPBlocking.py` |
| 高 | 域名清单不跳表头，把 `"domain"` 当域名 | `compareGroup.py` |
| 高 | `db.find()` 返回 list 却调用 `.batch_size()` | `CleanUp.py` |
| 高 | 硬编码 `/home/lhengyi/...`、`E:\...`、`D:\...` 路径 | 多处 |
| 中 | 全量 `list` 驻留（8.3M 行 ≈ 3–4GB）后逐条 `insert_one` | `CSV_DB_AfterDomainChange_DNSP.py` |
| 中 | 同一集合按解析器重复全表扫描 36 遍 | `DNSPoisoningPlot.py` |
| 中 | `scapy`/`tracert` 探测仅 Windows 可用 | `GFW_Location_IPBlocking.py` |

## 🧪 Data Semantics / 数据语义
| Folder | 描述 (中文) | Meaning (EN) |
|--------|-------------|--------------|
| DNSPoisoning | DNS 响应异常/投毒样本 | Poisoned / spoofed DNS responses |
| GFWLocation | 通过 TTL/路径推断位置 | Path localization inference |
| IPBlocking | IP 层面连接阻断证据 | IP level blocking indicators |
| CompareGroup | 不同阶段/运营商对比集 | Comparative grouped datasets |

## 🧬 Methodology / 方法简介
1. Passive & active collection (被动+主动探测结合)
2. Classification heuristics (TTL 异常、响应延迟、内容不一致)
3. Cross-operator differential analysis (跨运营商差异统计)
4. Temporal trend modeling (时间序列趋势拟合)

## 🛠 Scripts / 脚本说明
| Script | 作用 | Purpose |
|--------|------|---------|
| `collect.collect_dns` | **采集**：诚实的 DNS 观测记录 | Honest DNS observation collection |
| `collect.analyze` | **分析**：证据化信号报告 | Evidence-based signal report |
| `src/Database/*` | 历史数据入库（有已知缺陷） | Legacy ingestion (known issues) |
| `src/scripts/*` | 历史采集/清理脚本（有已知缺陷） | Legacy scripts (known issues) |

## 📊 File Statistics / 文件统计 (概览)
- CSV ≈ 400 份（原始与汇总）
- PNG ≈ 300+（图表与路径图）
- Python 脚本 ≈ 25
- Text/metadata ≈ 100+

## ⚠️ Notes / 注意事项
- Some raw data may contain noise; use `Problematic-Data` for exclusion patterns.
- Large path inferences may require increased recursion limits: `import sys; sys.setrecursionlimit(10000)`
- 请避免在生产或外部网络无授权条件下复现主动探测。

## 🧩 Extensibility / 扩展
可添加新运营商目录：`Lib/AfterDomainChange/<Carrier>/DNSPoisoning` 并复用现有聚合脚本。

## 🔒 Ethics & Compliance / 道德与合规
- 所有测试应遵守当地法律法规与服务协议。
- 禁止对非授权目标进行大规模主动探测。

## 🐛 Troubleshooting / 故障排除
| 问题 | 可能原因 | 解决方案 |
|------|----------|----------|
| CSV 解析失败 | 分隔符不一致 | 指定 `sep`，或预清洗文件 |
| 图为空 | 数据过滤后为空集 | 放宽过滤条件或检查路径 |
| 内存过高 | 大规模批量载入 | 分块读取：`chunksize=` |

## 📤 Export / 数据导出
采集层输出为 append-only JSONL，本身就是可导出的结构化格式：
```bash
# 每行一条记录，可直接用 jq / pandas / duckdb 处理
python -m collect.analyze data/*.jsonl --out data/report.json
```

## 📚 License / 许可证
MIT License （详见 `LICENSE`）

## 🤝 Contributing / 贡献
欢迎提交：
- 新的检测启发式（请附 `limitations` 说明它不能证明什么）
- 更高质量的路径定位算法
- 数据清洗改进

PR 前请：
```bash
python3 -m unittest discover -s tests -p "test_*.py"
```

## ✨ Roadmap / 规划
- [ ] TCP 回退：响应 `TC=1` 时自动重查（当前仅如实记录截断标志）
- [ ] 未连接 socket / 抓包以观测第三方注入包源地址
- [ ] EDNS Client Subnet 探测，排除 R6 的 GeoDNS 混淆
- [ ] Add multi-region vantage point comparison
- [ ] Integrate BGP anomalies correlation

---
## 中文快速指引
1. 设置 `PYTHONPATH=src`（采集层无需第三方依赖）
2. `python -m collect.collect_dns --dry-run` 先看计划规模
3. `python -m collect.collect_dns --limit 100` 小样本试采，中断可续采
4. `python -m collect.analyze data/<run_id>.jsonl` 生成证据报告

> ⚠️ 报告输出的是**信号**而非结论。每条信号附带 `limitations`
> 说明它不能证明什么。详见 [`src/collect/README.md`](src/collect/README.md)。

---
## Citation / 引用
若本项目成果用于学术，请引用：
```
@misc{gfwresearch2025,
    title={GFW-Research: Longitudinal DNS Poisoning and Path Localization Study},
    year={2025},
    howpublished={\url{<repo-url>}}
}
```

