# 入库层 (src/ingest)

把 `Lib/` 下的历史测量数据**流式、正确地**写入 MongoDB。
取代 `legacy/` 下那批 `CSV_DB_*.py` 脚本。

## 为什么重写

旧脚本不是"有点慢"，而是**产出错误数据**。以下均为对真实数据的实测复现：

| 缺陷 | 位置 | 实测后果 |
|---|---|---|
| IP 列用 `+` 拼接字符串 | `legacy/Database_DNSPoisoning_CSV_DB_AfterDomainChange_DNSP.py:62,98,129` | 8,307,478 行 **100% 解析失败** |
| 把解析结果列当 `dns_server` | 同上 `:86-89` | CT 数据的"服务器"是 `['104.21.25.234',...]` |
| `record_type` 按 DNS 服务器地址族判定 | `legacy/scripts_Error_Codes.py:45` | 25 个外发 DNS 全是 IPv4 → AAAA 全丢 |
| `error_code` 取 `answered` 后一个词 | `legacy/Database_Helper_error_code_dnspoisoning.py:25` | 产出 `'erying'`/`'SERVFAI'`（代码里已在硬编码过滤）|
| DNS 清单取 `parts[0]`（实为 `Region`）| `legacy/scripts/GFW_Location_IPBlocking.py` | 把 `"Global"` 当服务器地址 |
| 域名清单不跳表头 | `legacy/scripts/compareGroup.py` | 把字面量 `"domain"` 当域名查询 |
| 全量 `list` 驻留后逐条 `insert_one` | `legacy/Database_*.py` | 830 万行需数 GB，且未跑通 |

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
cm_dnsp: 34 文件 / 8,307,478 行 / 峰值 RSS 23.2 MB / 112 秒
```

（旧实现同数据量需数 GB，且未跑通。）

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

被拒的行一定会在报告里出现并有原因 —— 这是事实，必须可见，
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

单值 IP 字段同样要校验。`IP_BLOCKING` 表的 `ip` 列曾用普通字符串解析，
`1.2.3.4.5` 这类值会**原样写进数据库**；现在改用 `parse_single_ip()`
（返回 `ParseResult`），非法值计入 `field_issues`，必填字段缺失则拒行。

```python
parse_ips("['1.2.3.4']['::1']")   # 多值：合并 + 去重 + 上报被拒项
parse_single_ip("1.2.3.4.5")      # 单值：非法 -> rejected=['1.2.3.4.5']
```

多值字段按**集合**语义合并：同一个 IP 同时出现在 `result_ipv4` 与
`result_ipv6` 时只保留一次（早期实现是简单拼接，会产生重复项）。

## 用法

```bash
export PYTHONPATH=src

# 1. 先验证解析，不连数据库
python -m ingest.ingest_cli --dry-run

# 2. 只验证某个数据源
python -m ingest.ingest_cli --dry-run --source cm_dnsp

# 3. 真实入库（需 pymongo + MongoDB）
python -m ingest.ingest_cli

# 4. 指定连接目标（也可用环境变量 GFW_MONGO_URI / GFW_MONGO_DB / GFW_MONGO_COLLECTION）
python -m ingest.ingest_cli --uri mongodb://127.0.0.1:27017/ \
    --database MergedDatabase --collection Ingested

# 5. 输出 JSON 报告
python -m ingest.ingest_cli --dry-run --json --out data/ingest-report.json
```

`--dry-run` 不需要 pymongo：`pymongo` 是函数内延迟导入的，
这条路径在纯标准库环境下可用。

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

**"零拒绝"不等于"数据完美"。** 两个统计口径必须分开看：

| 指标 | 含义 | 当前值 |
|---|---|---|
| `rows_rejected` | 整行无法入库（缺必填字段等）| 0 |
| `field_issues` | 字段里有**值**无法解析（非法 IP、损坏字符）| 见下 |
| `corrupted_rows` | 含字符级损坏的行数 | 见下 |

实测 `bdc_dnsp`（变更前 DNS 数据）：

```
files_read   36      rows_read    3456      rows_written  3456
field_issues {china_ips: 4,113,126, global_ips: 4,268,154}
corrupted_rows 大量（字符级损坏）
```

原始 CSV 里，一条 DNS 错误消息被**按字符拆进了列表**：

```csv
['39.156.66.18', 'T', 'h', 'e', ' ', 'r', 'e', 's', ...]
```

解析器保留其中合法的 IP、把垃圾计入 `field_issues` —— 这是正确行为。
但在早期实现里，`_ips` 适配器只返回 `.values`，**`rejected` 与 `corrupted`
被整个丢掉**，于是"源数据有多脏"在报告里完全消失。

现在这些计数会出现在 `--dry-run` 报告的 `field_issues` 行里。
看到这个数字很大，说明源数据本身有问题，而不是入库器坏了。

## 性能优化记录

`benchmarks/bench_legacy.py` 量化了旧实现开销（in-memory 等价模型，可离线复现）：

| 优化项 | 实测收益 |
|---|---|
| 36 次全表扫描 → 单次扫描 | **10.8x**（10 万文档）|
| 全量驻留 → 生成器流式 | 峰值 **99.5x** 降低（10 万行）|
| `gc.collect()` 每 1000 条 → 每 100,000 条 | **923x** 开销降低 |
| 逐条 `insert_one` → 批量 | **998x** |

数字会随机器变化，量级才是重点。复现：`python benchmarks/bench_legacy.py`。

### 一个被证伪的假设

曾把「`_process_document` 把 CPU 工作包在锁里」列为性能问题。
**实测证明这是错的**：缩小锁粒度只有约 1.0x 收益，因为 GIL 下
CPU 密集线程本就无并行收益。真正的问题是 `gc.collect()`。

因此 `legacy/Database/Database_Table_Merge.py` 的修复重点是：

- `max(CPU_CORES*2, 64)` → `max(1, min(CPU_CORES, 16))`（原意应为上限而非下限）
- `gc.collect()` 每 1000 条 → 每 100,000 条

## 数据源清单

| key | 目录 | 格式 |
|---|---|---|
| `cm_dnsp` | `Lib/AfterDomainChange/China-Mobile/DNSPoisoning` | CSV |
| `ct_dnsp` | `Lib/AfterDomainChange/China-Telecom/DNSPoisoning` | CSV（对比式表）|
| `bdc_dnsp` | `Lib/BeforeDomainChange/DNSPoisoning` | CSV（对比式表）|
| `cm_gfwl` | `Lib/AfterDomainChange/China-Mobile/GFWLocation` | Python 字典字面量行 |
| `ct_gfwl` | `Lib/AfterDomainChange/China-Telecom/GFWDeployed` | 纯文本 |
| `bdc_gfwl` | `Lib/BeforeDomainChange/GFWLocation` | 纯文本 |
| `ct_ipb` | `Lib/AfterDomainChange/China-Telecom/IPBlocking` | CSV |
| `bdc_ipb` | `Lib/BeforeDomainChange/IPBlocking` | CSV |
| `bdc_mac_ipb` | `Lib/BeforeDomainChange/Mac/IPBlocking` | CSV |
| `bdc_cg_ipb` | `Lib/BeforeDomainChange/CompareGroup/IPBlocking` | CSV |

目录不存在时该源会记 `files_failed=1` 并在报告里写明，
不会静默跳过。
