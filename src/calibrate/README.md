# 校准层 (src/calibrate)

构建**可用于判据**的测量基准。

项目原有的 `src/Import/CorrectIPResult.csv` 不够格当基准：

| 缺陷 | 后果 |
|---|---|
| 只有 8.8.8.8 一个视角 | 单点快照被当作真理 |
| 只有 IPv4，无 AAAA | IPv6 污染完全无法校准 |
| 没有时间戳 | 无法判断是否过期 |
| 没记录采集条件 | 不可复现 |
| 覆盖 8,534/10,000 域名 | 分母本身有问题 |

拿它做"答案是否异常"的判据，等于把单个解析器的一次快照当基准。
CDN 轮换、GeoDNS、解析器缓存都会直接导致假阳性。

---

## 两个独立工具

### 1. `calibrate.domains` —— 域名列表构建

```bash
# 联网：从 Tranco 下载
python -m calibrate.domains --target 20000

# 离线：复用已缓存的 data/domains_raw/tranco.zip
python -m calibrate.domains --no-fetch --target 20000

# 同时排除旧列表里的坏域名
python -m calibrate.domains --no-fetch --target 20000 \
    --exclude-old src/Import/domains_list.csv
```

数据源：**Tranco**（学术测量事实标准，多上游加权排名，每日更新，可复现）。

输出 `data/domains_list.json`（注意：不是 `src/Import/`）。选择 JSON 而非 CSV 的理由：

- 需要携带**元数据**（来源、快照日期、过滤规则、分组标签）
- 需要支持**分组**（`china_tld` / `cdn` / `top1k` / `general`）以便分层采样
- 2 万域名带元数据约 2.2 MB，解析开销与 CSV 同量级

采集层会优先使用这个 JSON（存在时），否则回退到
`src/Import/domains_list.csv`。两者格式 `collect.inventory.load_domains()`
都支持。

**垃圾域名识别必须精确**。第一版判据用 `"test." in domain`，把
`speedtest.net`、`pingtest.net`、`typingtest.com`、`geetest.com` 全误杀了。
误杀的代价比留着垃圾更大 —— 它在样本里制造系统性缺失。

现在的判据（全部高置信度）：

- RFC 2606/6761 保留域：`example.com`、`test.com`、`invalid`…
- 纯 hex 标签 ≥ 12 位（DGA 特征；门槛 12 避免误杀 4–6 位短品牌名）
- 纯数字标签 ≥ 8 位（`163.com`/`360.cn` 是真实的，保留）

### 2. `calibrate.build_baseline` —— 实测基准

```bash
python -m calibrate.build_baseline --sample 300 --out data/baseline.json
```

从当前采集点对同一批 (domain, qtype) 用多个解析器实测，产出：

- 每个 (domain, qtype) 的 `global_view` / `china_view`
- 共识质量分级（`strong` / `moderate` / `weak` / `insufficient_support`）
- **每个解析器的健康度**（可用率、失败原因分布）
- 完整采集条件（vantage point、参数、输入哈希、时间戳）

`--sample N` 用确定性种子做随机抽样，避免"只取前 N 个"带来的采样偏差
（清单按字母序排列，前 N 个系统性偏向数字开头的域名）。

### 产物被谁消费

`data/baseline.json` 不是"生成了放着看"的产物 ——
`collect.analyze` 会**默认优先**加载它作为 R1 的基线：

```bash
python -m collect.analyze data/<run_id>.jsonl --out data/report.json
# 报告里的 baseline_source 会写明用的是哪一份：
#   "calibration.baseline.v1 (多解析器实测)"
#   "CorrectIPResult.csv (8.8.8.8 历史快照)"
```

加载时只收录有明确答案的状态（`consensus` / `low_support_consensus` /
`china_only_consensus` 等），`unresolvable` / `nxdomain` 不是可比答案，
不会进入基线。

`min_global_support` 参数真正参与共识质量分级（决定
`insufficient_support` 的门槛），不是装饰性参数。

---

## 关键设计决策

### IP 分类只有一处实现

`classify_ip` 是 `collect.addressing.classify_address` 的别名，
与 `collect.evidence` 用的是**同一份**代码。

早期两个模块各有一份保留段列表且内容不一致：`build_baseline` 少了
RFC 5737 的 `192.0.2.0/24`、`198.51.100.0/24`、`203.0.113.0/24` 和
RFC 3849 的 `2001:db8::/32`。后果是返回文档段的解析器会被判为
`public`，于是**文档地址可以混进 consensus 被当作可信真值**，
而 R2 又把同样的地址判为 `reserved` —— 同一份数据两处结论相反。

`tests/test_collect.py::test_classification_is_shared_with_calibrate`
逐个地址比对两个入口，防止再次分叉。

### 状态分类必须区分「没测到」和「测到了异常」

```
consensus             两侧一致且有共识
geo_divergence        两侧都是公网 IP 但不同   ← CDN/GeoDNS 常态，不是审查
blackhole_divergence  一侧出现 0.0.0.0 / 环回   ← 强异常信号
nxdomain              域名真的不存在
no_a_record           域名有效但无 A/AAAA 记录
unresolvable          超时/SERVFAIL 等失败
low_support_*         样本不足，不能当共识
consensus_non_public  共识里混入了非公网地址
```

实测 300 域名抽样：25 个 `geo_divergence` **全部**是 Akamai/Google/AWS
的不同边缘 IP，**没有一个**是审查。如果把它们统称为 `split`，
就会被误读成 25 个审查案例。

### 共识需要最低支持度

`2/2` 和 `20/20` 的"一致"完全不是一个量级。没有质量分级，
基准会把两个解析器的巧合当成真值。

### 高失败率解析器不参与投票

从境外采集点实测，6 个中国解析器失败率约 **98.7%**：

```
211.136.17.107  China Mobile    98.7%
202.96.128.86   China Telecom   98.7%
117.50.11.11    OneDNS          98.7%
...
180.76.76.76    Baidu DNS        1.2%   ← 可达
119.29.29.29    DNSPod           0.8%   ← 可达
```

让不可达的解析器参与投票只会稀释真实共识。健康度随基准一起落盘，
下游可据此判断每条条目的可信度。

---

## 诚实的边界（写在产物里）

- **采集点决定能看到什么**。若采集点不在中国大陆，`china_view`
  是"从境外访问中国解析器看到的结果"，**不等于**中国用户的真实结果。
- 共识只表示"多个解析器给出相同答案"，不表示该答案"正确"。
- `geo_divergence` 是 CDN 常态；只有 `blackhole_divergence` 才是强信号。
- 基准带 `built_at`，CDN 会变，使用者必须自行判断时效性。

这些边界不只是写在文档里 —— 它们被逐条写进基准文件的 `caveats` 字段，
跟着数据一起传播。

---

## 实测结果（300 域名抽样，21,000 次查询）

| 指标 | 值 |
|---|---|
| `pairs_total` | 600 |
| `with_consensus` | 332 |
| `divergence` | 25（全部 `geo_divergence`）|
| `no_consensus` | 243 |

按状态的细分：

```
consensus             266
low_support_consensus  56
low_support_non_public 10
geo_divergence         25
nxdomain                4
no_a_record             2
unresolvable          237
```

数据来源：`data/baseline.json`（gitignored，可用 `build_baseline` 重建）。
