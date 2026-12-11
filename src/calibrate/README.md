# 校准层 (src/calibrate)

构建**可用于判据**的测量基准。项目原有的 `CorrectIPResult.csv` 不够格：

| 缺陷 | 后果 |
|---|---|
| 只有 8.8.8.8 一个视角 | 单点快照被当作真理 |
| 只有 IPv4，无 AAAA | IPv6 污染完全无法校准 |
| 没有时间戳 | 无法判断是否过期 |
| 没记录采集条件 | 不可复现 |
| 覆盖 8,534/10,000 域名 | 分母本身有问题 |

拿它做"答案是否异常"的判据，等于把单个解析器的一次快照当基准。
CDN 轮换、GeoDNS、解析器缓存都会直接导致假阳性。

## 两个独立工具

### 1. `calibrate.domains` —— 域名列表构建

```bash
python -m calibrate.domains --target 20000 --exclude-old src/Import/domains_list.csv
```

数据源：**Tranco**（学术测量事实标准，多上游加权排名，每日更新，可复现）。

输出 `src/Import/domains_list.json`，选择 JSON 而非 CSV 的理由：

- 需要携带**元数据**（来源、快照日期、过滤规则、分组标签）
- 需要支持**分组**（`china_tld` / `cdn` / `top1k` / `general`）以便分层采样
- 1 万域名带元数据约 1.5MB，解析开销与 CSV 同量级

**垃圾域名识别必须精确**。第一版判据用 `"test." in domain`，把
`speedtest.net`、`pingtest.net`、`typingtest.com`、`geetest.com` 全误杀了。
误杀的代价比留着垃圾更大 —— 它在样本里制造系统性缺失。

现在的判据（全部高置信度）：
- RFC 2606/6761 保留域：`example.com`、`test.com`、`invalid`…
- 纯 hex 标签 ≥ 12 位（DGA 特征；门槛 12 避免误杀 4-6 位短品牌名）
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

## 关键设计决策

### 状态分类必须区分「没测到」和「测到了异常」

```
consensus           两侧一致且有共识
geo_divergence      两侧都是公网 IP 但不同  ← CDN/GeoDNS 常态，不是审查
blackhole_divergence 一侧出现 0.0.0.0 / 环回  ← 强异常信号
nxdomain            域名真的不存在
no_a_record         域名有效但无 A/AAAA 记录
unresolvable        超时/SERVFAIL 等失败
low_support_*       样本不足，不能当共识
```

实测 300 域名抽样：25 个 `geo_divergence` **全部**是 Akamai/Google/AWS
的不同边缘 IP，**没有一个**是审查。如果把它们统称为 `split`，
就会被误读成 25 个审查案例。

### 共识需要最低支持度

`2/2` 和 `20/20` 的"一致"完全不是一个量级。没有质量分级，
基准会把两个解析器的巧合当成真值。

### 高失败率解析器不参与投票

从本采集点（新加坡）实测，6 个中国解析器失败率 **98%**：

```
211.136.17.107  China Mobile    98.5%
202.96.128.86   China Telecom   98.3%
117.50.11.11    OneDNS          98.3%
...
180.76.76.76    Baidu DNS        0.5%   ← 可达
119.29.29.29    DNSPod           0.3%   ← 可达
```

让不可达的解析器参与投票只会稀释真实共识。健康度随基准一起落盘，
下游可据此判断每条条目的可信度。

## 诚实的边界（写在产物里）

- **采集点决定能看到什么**。本机在新加坡（AS16509），因此
  `china_view` 是"从境外访问中国解析器看到的结果"，
  **不等于**中国用户的真实结果。这个区别必须在解读时牢记。
- 共识只表示"多个解析器给出相同答案"，不表示该答案"正确"。
- `geo_divergence` 是 CDN 常态；只有 `blackhole_divergence` 才是强信号。
- 基准带 `built_at`，CDN 会变，使用者必须自行判断时效性。

## 实测结果（新列表 300 域名抽样，21,000 次查询）

```
pairs_total  600
consensus    266
geo_divergence 25
low_support_*  66
nxdomain       4
unresolvable  237
```

对比旧列表（同为 300 抽样）：

| 指标 | 旧列表 | 新列表 |
|---|---|---|
| 有共识 | 307/600 (51.2%) | 332/600 (55.3%) |
| nxdomain | 11 | 4 |
| 纯 consensus | 227 | 266 |
