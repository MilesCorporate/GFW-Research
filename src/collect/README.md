# 采集层 (src/collect)

本目录是**诚实的网络测量采集层**。目标不是"证明存在污染"，而是：
**完整、可复现、可审计地记录网络实际返回了什么**，并把"我不知道"显式写进产物。

## 为什么重写

原 `src/scripts/` 与 `src/Database/` 的采集链路存在会直接污染数据的问题：

| 问题 | 位置 | 后果 |
|---|---|---|
| IP 列用 `+` 拼接字符串 | `CSV_DB_AfterDomainChange_DNSP.py:62,98,129` | `"['1.2.3.4']['::1']"` 不是合法字面量，**100% 解析失败** |
| 把解析结果列当 `dns_server` | 同上 `:86` | China-Telecom 的 `row[2]` 是 `china_result_ipv4`，产出假服务器名 |
| `record_type` 按 DNS 服务器地址族判定 | `Error_Codes.py:45` | 实测 25 个外发 DNS 全是 IPv4 → `record_type` 恒为 `A`，AAAA 全丢 |
| `error_code` 取 `answered` 后一个词 | `error_code_dnspoisoning.py:25` | 截断成 `'erying'`/`'SERVFAI'`，代码里已在硬编码过滤这些垃圾值 |
| DNS 服务器清单取 `parts[0]` | `GFW_Location_IPBlocking.py:73` | 首列是 `Region`，把 `"Global"` 当服务器地址 |
| 域名清单不跳表头 | `compareGroup.py:150` | 把字面量 `"domain"` 当域名查询 |
| 异常被 `except: pass` 吞掉 | 多处 | 丢失的失败 = 丢失的数据，分母失真 |

## 设计原则

1. **采集与判定分离**
   `collect_dns` 只写观测记录，字段里**没有** `is_poisoned`。
   所有推断集中在 `evidence.py`，是带版本号的纯函数。

2. **不吞异常**
   每个失败都写成 `probe_error` 记录，附异常类型与消息。
   `run_end` 里有 `observations` / `errors` / `outcomes` 三个计数，
   它们必须能对上：`observations + errors == 计划单元数`。

3. **保留原始证据**
   每条观测记录：事务 ID、线上 qname（0x20 随机化后）、
   请求/响应报文的 sha256、响应字节数、rcode、全部 flags、
   每条 RR 的 TTL、authority 段、EDNS 信息、耗时。
   这些是后续复核的唯一依据。

4. **可恢复**
   输出 append-only JSONL + SQLite 断点库。
   进程被杀后用同一条命令续采，不会重采也不会漏采。

5. **可复现**
   `run_start` 落盘：输入清单的 sha256、全部参数、采集点身份
   （hostname / platform / python / 本机地址）。

## 目录

```
src/collect/
    config.py        路径解析（消除硬编码绝对路径）
    inventory.py     域名/解析器清单加载与校验，基线加载
    dns_wire.py      DNS 报文编解码（纯标准库）
    dns_probe.py     单次探测：发查询、收响应、校验回显
    reachability.py  TCP/ICMP 可达性探测（跨平台，无特权）
    records.py       记录 schema 与 JSONL 持久化
    scheduler.py     并发调度、断点续采、背压
    evidence.py      证据规则（R1–R7），输出信号而非结论
    collect_dns.py   采集 CLI
    analyze.py       分析 CLI
tests/
    test_collect.py        编解码/清单/探针/持久化/调度
    test_evidence_rules.py 群体规则 (R6/R7) 的边界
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

# 5. 生成证据报告
python -m collect.analyze data/<run_id>.jsonl --out data/report.json
```

## 采集层刻意**不做**的事

| 不做 | 原因 |
|---|---|
| 标记任何域名"被污染" | 单次观测无法排除缓存、anycast、CDN 轮换、瞬时丢包 |
| 把超时/`SERVFAIL` 当异常信号上报 | 它们是可用性事实，不是审查证据 |
| 用 `resolver.resolve()` 高层 API | 异常里丢掉了 flags/TTL/回显等全部证据 |
| 用 `ast.literal_eval` 解析 CSV 字段 | 这是脆弱约定，已多次导致整列数据失效 |
| 静默跳过解析失败的行 | 会让分母失真，且无法回答"为什么少了数据" |

## 规则说明

`evidence.py` 输出的是**信号**，每条带 `severity` / `confidence` /
`limitations`。`limitations` 是本层最重要的字段：它写明这条信号**不能**
证明什么。

| 规则 | 含义 | 是否污染证据 |
|---|---|---|
| R1 `answer_divergence` | 与历史基线答案完全不相交 | 弱（基线会过期） |
| R2 `non_public_answer` | 公共域名返回私有/保留地址 | 强，但企业内网可能合法 |
| R3 `response_integrity` | 响应未正确回显查询（id/qname/qtype/0x20） | 强 |
| R4 `resolution_failure` | SERVFAIL/REFUSED/NXDOMAIN | **否**，可用性事实 |
| R5 `no_response` | 超时/网络错误 | **否**，原因不可区分 |
| R6 `cross_resolver_split` | 境内外视角答案分裂 | 中，CDN/GeoDNS 会产生同样模式 |
| R7 `temporal_instability` | 同一解析器答案随观测变化 | 弱，负载均衡会产生同样模式 |

`analyze` 的输出里**故意没有** `poisoned_domains` 这个字段。
把信号数当作污染数是误读，报告里已写入 `disclaimer`。

## 已知限制

- **UDP connect 后内核会过滤非对端报文**，因此本层无法观测"第三方注入包"
  的源地址。要测需用未连接 socket 或抓包，尚未实现。已在代码注释中标注，
  不会假装检查过。
- **没有 TCP 回退**：响应 `TC=1` 被如实记录，但不会自动改用 TCP 重查。
  大数据集下会把截断造成的"答案缺失"误当成"无答案"。
- **基线 `CorrectIPResult.csv` 是 8.8.8.8 的历史快照**，会随 CDN 变化过期，
  只能作为弱证据。
- **未做 EDNS Client Subnet 探测**，R6 的 GeoDNS 混淆无法排除。
