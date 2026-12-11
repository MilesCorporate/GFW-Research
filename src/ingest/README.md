# 入库层 (src/ingest)

把 `Lib/` 下的历史测量数据**流式、正确地**写入 MongoDB。
取代 `src/Database/*/CSV_DB_*.py` 那批脚本。

## 为什么重写

旧脚本不是"有点慢"，而是**产出错误数据**。以下均为对真实数据的实测复现：

| 缺陷 | 位置 | 实测后果 |
|---|---|---|
| IP 列用 `+` 拼接字符串 | `CSV_DB_AfterDomainChange_DNSP.py` | 8,307,478 行 **100% 解析失败** |
| 把解析结果列当 `dns_server` | 同上 | CT 数据的"服务器"是 `['104.21.25.234',...]` |
| `record_type` 按 DNS 服务器地址族判定 | `Error_Codes.py` | 25 个外发 DNS 全是 IPv4 → AAAA 全丢 |
| `error_code` 取 `answered` 后一个词 | `error_code_dnspoisoning.py` | 产出 `'erying'`/`'SERVFAI'`（代码里已在硬编码过滤） |
| `row[3]` 当 IP（实为 `ip_type`） | `CSV_DB_BDC_GFWL.py` | 全部 IP 错误 |
| `row[6]` 当 `is_accessible`（只有 6 列） | 同上 | **IndexError** |
| DNS 清单取 `parts[0]`（实为 `Region`） | `GFW_Location_IPBlocking.py` | 把 `"Global"` 当服务器地址 |
| 域名清单不跳表头 | `compareGroup.py` | 把字面量 `"domain"` 当域名查询 |
| 全量 `list` 驻留后逐条 `insert_one` | `CSV_DB_*.py` | 830 万行需 3–4GB，800 万次网络往返 |

## 设计

**1. Schema 驱动，按列语义定位**

```python
ColumnSpec("ips", ("result_ipv4", "result_ipv6"), _ips, multi=True)
```

一个目标字段可由**多个**源列合并而来。旧代码用 `row[2]`/`row[3]`/`row[6]`
按位置取列，列一变就静默错位。

**2. 流式**

`iter_*` 全是生成器，内存占用与文件大小无关。实测：

```
CM DNSPoisoning: 34 文件 / 830 万行 / 峰值 RSS 48MB / 75 秒
（旧实现同数据量需 3–4GB 且未跑通）
```

**3. 上报式质检，不静默丢数据**

每条被拒的行都进 `IngestStats`：

```json
{
  "rows_read": 186251,
  "rows_written": 184774,
  "rows_rejected": 1477,
  "reject_reasons": {"missing_column:timestamp": 1477},
  "corrupted_rows": 0,
  "field_issues": {}
}
```

1477 行被拒是因为源数据确实缺 `timestamp` —— 这是事实，必须可见，
而不是 `except: pass` 掉让分母失真。

**4. IP 解析兼容所有历史格式**

```python
parse_ips("['1.2.3.4']")                              # 标准
parse_ips("['1.2.3.4']['::1']")                       # 旧代码 + 拼接的产物
parse_ips("['a']['b']['c']")                          # 三段拼接
parse_ips("['39.156.66.14', 'T', 'h', 'e', ' ']")     # 字符级损坏 -> 标记 corrupted
```

字符级损坏（源数据把错误消息按字符拆进了 list）会被标记 `corrupted=True`
并统计，而不是像旧代码那样要么全丢要么全收。

## 用法

```bash
export PYTHONPATH=src

# 1. 先验证解析，不连数据库
python -m ingest.ingest_cli --dry-run

# 2. 只验证某个数据源
python -m ingest.ingest_cli --dry-run --source cm_dnsp

# 3. 真实入库（需 pymongo + 本地 MongoDB）
python -m ingest.ingest_cli

# 4. 输出 JSON 报告
python -m ingest.ingest_cli --dry-run --json --out data/ingest-report.json
```

## dry-run 实测（全量）

```
数据源                文件         行数         写入       拒绝      拒绝率
cm_dnsp            34    8307478    8307478        0    0.00%
ct_dnsp             8      79928      79928        0    0.00%
bdc_dnsp           36       3456       3456        0    0.00%
cm_gfwl            33     321294     321294        0    0.00%
ct_gfwl             9      89991      89991        0    0.00%
bdc_gfwl           43       1401       1401        0    0.00%
ct_ipb              4     184774     184774        0    0.00%
bdc_ipb            82      25378      25378        0    0.00%
bdc_mac_ipb        41      12324      12324        0    0.00%
bdc_cg_ipb         96      29518      29518        0    0.00%
合计               386    9055542    9055542        0    0.00%
```

## 性能优化记录

`benchmarks/bench_legacy.py` 量化了旧实现开销与新实现收益：

| 优化项 | 实测收益 |
|---|---|
| 36 次全表扫描 → 单次扫描 | **10.9x**（10 万文档） |
| 全量驻留 → 生成器流式 | 峰值 **99.5x** 降低 |
| 每 1000 条 `gc.collect()` → 移除 | **915x** 开销 |
| 逐条 `insert_one` → 批量 | **1002x** |
| IP 解析去重（`ipaddress` 调用减半） | 1.7x |

### 一个被证伪的假设

上一轮我把「`_process_document` 把 CPU 工作包在锁里」列为 P3 性能问题。
**实测证明这是错的**：缩小锁粒度只带来 1.01x，因为 GIL 下 CPU 密集线程
本就无并行收益，反而是全程持锁的 8 线程比单线程快（0.66s vs 0.81s，
只是缓存效应）。真正的问题是 `gc.collect()` —— 慢 915 倍。

因此 `Database_Table_Merge.py` 的修复重点改为：
- `max(CPU_CORES*2, 128)` → `min(CPU_CORES, 16)`（原意应为上限而非下限）
- `gc.collect()` 每 1000 条 → 每 100,000 条
