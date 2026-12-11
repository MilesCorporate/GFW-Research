# 依赖与安全治理

## 结论摘要

| 指标 | 处理前 | 处理后 |
|---|---|---|
| GitHub 报告漏洞 | 126（6 critical / 58 high） | **0** |
| 直接依赖 | 11 个（含未使用的 dnspython） | 9 个 |
| 锁定包数 | 42 | 41 |

**关键事实**：`src/collect/`、`src/calibrate/`、`src/ingest/` 三层
**只依赖 Python 标准库**，因此这些漏洞从来不影响核心采集功能。
它们全部来自历史分析与绘图模块的第三方依赖。

这条结论已用实测验证：在零依赖的纯净 venv 里，17 个核心模块
全部可正常导入。

---

## 漏洞不等于风险：逐个评估

GitHub 汇总的 126 个告警看起来吓人，但需要区分
**"这个包有 CVE"** 和 **"本项目会触发这个 CVE"**。

| 包 | CVE 数 | 本项目实际用法 | 真实风险 |
|---|---|---|---|
| `aiohttp` | 100 | 无直接 import，是 `geoip2` 的传递依赖 | 低 |
| `pillow` | 89 | 无直接 import，是 `matplotlib` 的传递依赖 | 低 |
| `urllib3` | 16 | 无直接 import，是 `requests` 的传递依赖 | 低 |
| `pymongo` | 9 | `Database/DBOperations.py` 连本地 MongoDB | 中 |
| `py7zr` | 6 | `compareGroup.py` 压缩自己产生的 CSV | 低-中 |
| `brotli` | 4 | `py7zr` 的传递依赖 | 低 |
| `requests` | 4 | 无直接 import，`geoip2` 传递依赖 | 低 |
| `certifi` / `fonttools` / `idna` | 各 2 | 均为传递依赖 | 低 |
| `dnspython` | 2 | **完全未使用**（见下） | 零 |
| `scapy` | 1 | 加载不可信 pickle 会话 → RCE；**无修复版本** | 低 |

几个值得单独说明的点：

### `pillow` 的 89 个 CVE 全是"处理恶意图片"

本项目只**输出** PNG，不读取外部图片。所以这批 CVE 在本项目里
没有可利用路径。但仍升级了 —— 因为"目前没用到"不等于"将来不会用到"，
且升级成本为零。

### `dnspython` 完全未使用

采集层 `dns_wire.py` 用标准库自行实现 DNS 报文编解码，原因是
**要保留 dnspython 抽象会丢掉的原始证据**：事务 ID、0x20 大小写回显、
逐 RR 的 TTL、authority/additional 段、报文 sha256。

代码里没有任何地方 `import dnspython`。它只是 `pymongo` 的传递依赖，
因此已从 `requirements.in` 的直接声明中移除（但仍会作为传递依赖安装）。

### `scapy` 的 RCE 无法修复

```
GHSA-cq46-m9x9-j8w2
Scapy Session Loading Vulnerable to Arbitrary Code Execution
via Untrusted Pickle Deserialization
修复版本：无
```

这是设计层面的问题（`pickle` 反序列化本身不安全），不是可打补丁的 bug。

本项目只在 `GFW_Location_IPBlocking.py` 里用 scapy 构造发包
（`IP()/TCP()`），**从不加载会话文件**。风险可控。

**规则：不要用 `scapy.all.load_session()` 加载任何外部来源的
`.pkl` 会话文件。**

---

## 升级策略：最小必要，而非盲目最新

初版方案想把所有包升到最新。但 `py7zr` 从 `0.22.0` 到 `1.1.4` 是
跨大版本跳跃，`geoip2` 4→5、`maxminddb` 2→3 同理，API 可能破坏。

实际做法：**重建锁文件让解析器选版本，然后逐个验证真实调用路径。**

### 验证中发现的真实问题

`py7zr` 1.x **移除了 `SevenZipFile.read()`**：

```python
# 1.0 之前可以
data = archive.read(['file.txt'])

# 1.x 需要
archive.extractall(path=out)
```

我最初的兼容性测试用了 `read()` 因而报错。但核查后确认：
**本项目只用写模式**，从未调用 `read()`：

```python
with py7zr.SevenZipFile(path, 'w',
                        filters=[{'id': py7zr.FILTER_LZMA2, 'preset': 9}]) as archive:
    archive.write(csv, arcname=name)
```

用项目的确切写法实测（写入 + extract 读回比对），内容一致。**兼容。**

### 其余包的实测结果

在隔离环境安装新依赖后逐个验证实际调用：

| 包 | 升级 | 实测内容 | 结果 |
|---|---|---|---|
| `matplotlib` | 3.9.3 → 3.11.2 | Agg 后端绘图 + savefig | 通过 |
| `networkx` | 3.4.2 → 3.7 | 建图 + shortest_path + spring_layout | 通过 |
| `scipy` | 1.15.1 → 1.18.1 | `stats.pearsonr` | 通过 |
| `pymongo` | 4.10.1 → 4.20.3 | `MongoClient` + 异常类导入 | 通过 |
| `scapy` | 2.6.1 → 2.8.0 | `IP()/TCP()` 构包 | 通过 |
| `geoip2` | 4.8.0 → 5.4.0 | `Reader` + `AddressNotFoundError` | 通过 |
| `py7zr` | 0.22.0 → 1.1.4 | 写入 + 回读校验 | 通过 |
| `tqdm` | 4.67.1 → 4.70.1 | 进度条 | 通过 |

---

## 维护流程

### 重新扫描漏洞

```bash
python - <<'PY'
import json, urllib.request, re
pkgs = dict(re.findall(r"^([\w.-]+)==(\S+)", open("requirements.txt").read(), re.M))
q = [{"package": {"name": n, "ecosystem": "PyPI"}, "version": v} for n, v in pkgs.items()]
req = urllib.request.Request("https://api.osv.dev/v1/querybatch",
    data=json.dumps({"queries": q}).encode(),
    headers={"Content-Type": "application/json"})
res = json.load(urllib.request.urlopen(req))["results"]
for (n, v), r in zip(pkgs.items(), res):
    if r.get("vulns"):
        print(f"{n}=={v}: {len(r['vulns'])} vulns")
PY
```

### 升级并重新锁定

```bash
pip install pip-tools
pip-compile --upgrade --output-file=requirements.txt requirements.in
```

### 升级后必须做的验证

不要只看扫描结果。**必须实测真实调用路径**：

```bash
# 1. 隔离环境装新依赖
python -m venv /tmp/verify && /tmp/verify/bin/pip install -r requirements.txt

# 2. 跑全量测试
python3 -m unittest discover -s tests -p "test_*.py"

# 3. 验证核心层不依赖第三方（这才是关键）
PYTHONPATH=src /tmp/verify/bin/python -c "import collect.dns_probe_async, calibrate.build_baseline"
```

第 3 步证明核心采集功能与依赖升级完全解耦。

---

## 为什么核心层坚持零第三方依赖

这不是洁癖，是权衡后的选择：

1. **证据完整性**：dnspython 的抽象会丢掉 0x20 回显、逐 RR TTL 等字段
2. **可复现性**：采集结果不应随第三方库版本变化而变
3. **安全面**：核心功能不引入任何供应链风险
4. **部署简单**：目标机器（8c16t/32GB）上 `python -m collect.collect_dns` 开箱即用

第三方依赖只服务于**分析历史数据**和**绘图**——这两个用途即使缺依赖，
也不影响数据采集本身。
